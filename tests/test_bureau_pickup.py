from __future__ import annotations

import ast
import asyncio
import hashlib
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import grabowski_bureau_pickup as pickup


REAL_CANONICAL_REGISTRY_BINDING = pickup._canonical_registry_binding
REAL_ASSERT_REGISTRY_BINDING = pickup._assert_registry_binding
REAL_CURRENT_REGISTRY_REVISION_PROOF = pickup._current_registry_revision_proof
REAL_HEARTBEAT_LEASE_REPAIR = pickup._heartbeat_lease_repair


class BureauExecutorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = tmp.name
        self.resources = pickup.resources
        self.replace(self.resources, "RESOURCE_DB", Path(tmp.name) / "resources.sqlite3")
        self.rid = "BUR-RUN-20261229T000000Z-aaaaaaaaaa"
        self.owner = "bureau-run:" + self.rid
        self.keys = ["service:executor-one", "service:executor-two"]
        self.tid = "1" * 24
        self.resources.acquire_resources(self.owner, self.keys, purpose="fixture", ttl_seconds=900)
        self.snap = self.live()
        self.execution = dict(host="heim-pc", cwd=tmp.name, argv=["/bin/true"],
                              runtime_seconds=60, resume_policy="never", resource_keys=self.keys,
                              cpu_weight=100, io_weight=100, memory_max_bytes=None)
        request = self.rid + ":dispatch-1"
        source = dict(task_sha256="b" * 64, envelope_sha256="c" * 64, plan_sha256="d" * 64,
                      origin_ref="bureau:" + self.rid)
        self.identity = dict(purpose="bureau-dispatch:" + request, repository_head="a" * 40,
                             source_fingerprint_sha256=pickup._sha256(source), scope_sha256="e" * 64)
        self.handoff = dict(**source, **self.execution, run_id=self.rid, task_id="TEST",
                            mode="grabowski-task", request_id=request, policy="autonomous",
                            coordination_scope_sha256="e" * 64)
        self.run = dict(**source, run_id=self.rid, task_id="TEST", worker_id="worker",
                        heartbeat_at=datetime.now(timezone.utc).isoformat(), state="assigned",
                        external_system="grabowski-task", external_state="dispatching",
                        dispatch_request_id=request, external_id=None, reservations=[{"amount": 1}])
        stored = dict(owner_id=self.owner, task_id="TEST", resource_keys=self.keys,
                      lease_snapshots=self.snap)
        self.status = dict(status="coordinated", blocking=False, run=self.run,
                           stored_lease_binding=stored, lease=dict(status="active-bound", binding=stored))
        self.root = dict(source="journal-bound", registry_root=tmp.name, coordination_root=tmp.name,
                         registry_binding=dict(explicit=False, identity=dict(source_commit="a"*40)))
        self.replace(pickup, "_root_binding_for_run", lambda rid: self.root)
        self.replace(pickup, "_assert_registry_binding", lambda binding: None)
        self.replace(pickup.bureau, "_invoke_bureau", lambda args: self.handoff)
        self.replace(pickup, "_coordination_status_for_binding", lambda *args: (self.status, self.root))

    def replace(self, module, key, value):
        patch = mock.patch.object(module, key, value)
        patch.start()
        self.addCleanup(patch.stop)

    def live(self):
        return self.resources.bureau_run_lease_delegation_evidence(self.owner)["lease_snapshots"]

    def adopt(self, task=None, runtime=60):
        self.resources.adopt_bureau_execution(task or self.tid, self.rid, self.keys, self.snap, runtime)

    def test_prepared_only(self):
        read = pickup.prepared_task_leases
        self.assertEqual(read(self.rid, self.identity, self.execution), self.snap)
        for key, value in (("external_id", "late"), ("external_state", "dispatch-uncertain"),
                           ("dispatch_request_id", "different"), ("state", "verifying"),
                           ("reservations", []), ("heartbeat_at", "2020-01-01T00:00:00Z")):
            with self.subTest(key=key), mock.patch.dict(self.run, {key: value}):
                with self.assertRaises(pickup.BureauPickupError):
                    read(self.rid, self.identity, self.execution)
        for key in self.identity:
            with self.subTest(key=key), self.assertRaises(pickup.BureauPickupError):
                read(self.rid, {**self.identity, key: "foreign"}, self.execution)
        for key in self.execution:
            with self.subTest(key=key), self.assertRaises(pickup.BureauPickupError):
                read(self.rid, self.identity, {**self.execution, key: "foreign"})

    def test_exact_generation(self):
        with self.assertRaises(RuntimeError):
            self.adopt(runtime=890)
        self.snap[0] = dict(self.snap[0], acquired_at_unix=0)
        with self.assertRaises(RuntimeError):
            self.adopt()
        self.snap = self.live()
        self.resources.acquire_resources(self.owner, ["service:added"], purpose="scope drift")
        with self.assertRaises(RuntimeError):
            self.adopt()

    def test_retire_only_executor(self):
        r = self.resources
        self.adopt()
        with self.assertRaises(RuntimeError):
            self.adopt(task="2"*24)
        with self.assertRaises(PermissionError):
            r.release_task_authority_adoption("task:" + self.tid, self.tid)
        with self.assertRaises(sqlite3.IntegrityError):
            r.release_resources(self.owner, self.keys)
        with self.assertRaises(sqlite3.IntegrityError):
            r.renew_resources(self.owner, self.keys, ttl_seconds=600)
        self.assertEqual(self.live(), self.snap)
        with self.assertRaises(PermissionError):
            r.begin_task_terminalization(self.tid, 1, "task:" + self.tid, "completed",
                                         self.keys, task_projection={}, observation_sha256="b"*64)
        projection = dict(task_id=self.tid, state="completed",
                          launcher_json=json.dumps({"bureau_executor_run": self.rid}))
        for _ in range(2):
            r.begin_task_terminalization(self.tid, 1, "task:" + self.tid, "completed",
                                         self.keys, task_projection=projection, observation_sha256="a"*64)
            self.assertEqual(self.live(), self.snap)
        self.assertEqual(len(r.release_resources(self.owner, self.keys)["released"]), 2)

    def test_failed_executor_converges_after_parent_release(self):
        import grabowski_tasks as t

        r = self.resources
        self.adopt()
        projection = dict(task_id=self.tid, attempt=1, state="failed",
                          launcher_json=json.dumps({"bureau_executor_run": self.rid}))
        def retire(keys):
            return r.begin_task_terminalization(self.tid, 1, "task:" + self.tid, "failed",
                                                keys, task_projection=projection,
                                                observation_sha256="b"*64)
        with self.assertRaises(PermissionError):
            retire(self.keys[:1])
        transition = retire(self.keys)["transition_sha256"]
        receipt = r.complete_task_terminalization(self.tid, transition, "c"*64)
        self.assertEqual(receipt["revoked_resource_keys"], [])
        self.assertEqual(receipt["missing_resource_keys"], [])
        self.assertEqual(self.live(), self.snap)
        r.release_resources(self.owner, self.keys)
        record = dict(projection, lifecycle_receipt_sha256="c"*64, terminalization_sha256=transition,
                      resource_keys_json=json.dumps(self.keys))
        self.assertEqual(t._terminal_convergence_evidence_batch([record])[self.tid], (True, True))
        self.assertEqual(retire(self.keys)["transition_sha256"], transition)
        wrong = dict(receipt["prior_leases"][0], updated_at_unix=0)
        for override in (dict(prior_leases=[]), dict(requested_resource_keys=self.keys[:1]),
                         dict(prior_leases=[wrong, receipt["prior_leases"][1]]),
                         dict(revoked_resource_keys=self.keys), dict(lease_owner_id=self.owner),
                         dict(prior_leases_sha256="0"*64)):
            with self.subTest(override=override):
                self.assertEqual(t._terminal_convergence_evidence(
                    record, terminalization={**receipt, **override}), (True, False))

    def test_late_retirement_after_generation_replacement(self):
        r = self.resources
        self.adopt()
        projection = dict(task_id=self.tid, attempt=1, state="timed_out",
                          launcher_json=json.dumps({"bureau_executor_run": self.rid,
                                                    "bureau_executor_snapshots": self.snap}))
        # Simulate both expiry clocks in the private SQLite fixture.
        with sqlite3.connect(r.RESOURCE_DB) as db:
            db.execute("UPDATE task_authority_adoptions SET expires_at_unix=1")
            db.execute("DELETE FROM leases")
        r.acquire_resources("task:" + "2"*24, self.keys, purpose="unrelated")
        r.begin_task_terminalization("3"*24, 1, "task:" + "3"*24, "completed", [],
                                    task_projection={}, observation_sha256="b"*64)
        def retire(data):
            return r.begin_task_terminalization(self.tid, 1, "task:" + self.tid, "timed_out",
                                                self.keys, task_projection=data,
                                                observation_sha256="a"*64)
        changed = json.loads(projection["launcher_json"])
        changed["bureau_executor_snapshots"][0]["updated_at_unix"] = 0
        with self.assertRaises(PermissionError):
            retire(dict(projection, launcher_json=json.dumps(changed)))
        receipt = retire(projection)
        self.assertTrue(r.verified_executor_retirement(receipt, self.rid, self.keys))
        self.assertEqual(len(r.release_resources("task:" + "2"*24, self.keys)["released"]), 2)

    def test_concurrent_executors(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        barrier = Barrier(2)

        def start(identifier):
            barrier.wait(timeout=10)
            try:
                self.adopt(task=identifier)
            except RuntimeError as exc:
                self.assertIn("already delegated", str(exc))
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(start, ("1"*24, "2"*24))), 1)
        self.assertEqual(self.live(), self.snap)

    def isolated_dispatch(self):
        import grabowski_tasks as t

        for obj, key, path in [(t, "TASK_DB", "tasks.db"), (t.base, "AUDIT_LOG", "audit.jsonl"),
                               (t, "TASK_OUTPUT_ROOT", "output"),
                               (t, "TASK_OUTPUT_CAPTURE_SCRIPT_ROOT", "scripts")]:
            self.replace(obj, key, Path(self.directory) / path)
        self.replace(t.fleet, "fleet_host", lambda host: dict(
            transport="local", target="local", enabled=True, roles=["test"],
            command_allowlist=["*"], connect_timeout_seconds=10,
        ))
        self.replace(t, "TASK_OUTCOMES_DIR", Path(self.directory) / "outcomes")
        self.replace(pickup, "_journal_available", lambda rid: True)
        self.replace(t, "_require_recovery_gate", lambda *a, **kw: {"checked_at_unix": 131})
        launch = mock.Mock(return_value=dict(returncode=-15, timed_out=True, outcome_unknown=True,
                                             stdout="", stderr=""))
        self.replace(t, "_launch", launch)
        args = dict(**self.execution, operation_identity=self.identity)
        return t, launch, args

    def test_never_admitted_terminal_evidence(self):
        t, launch, args = self.isolated_dispatch()
        with mock.patch.object(self.resources, "adopt_bureau_execution", side_effect=RuntimeError("margin")):
            with self.assertRaisesRegex(RuntimeError, "margin"):
                t.grabowski_task_start(**args)
        launch.assert_not_called()
        tid = t.grabowski_task_find_by_request_id(self.run["dispatch_request_id"])["task_id"]
        row = t._row(tid)
        self.assertEqual(row["state"], "failed")
        self.assertEqual(t._terminal_convergence_evidence(row), (True, True))
        self.assertEqual(t._reconcile_candidate_rows(tid), [])
        receipt = self.resources.task_terminalization_record(tid, include_projection=True)
        self.assertEqual(receipt["prior_leases"], [])
        self.assertEqual(receipt["revoked_resource_keys"], [])
        self.assertEqual(self.live(), self.snap)
        launcher = json.loads(row["launcher_json"])
        del launcher["launch_not_dispatched"]
        altered = dict(row, launcher_json=json.dumps(launcher))
        self.assertEqual(t._terminal_convergence_evidence(altered), (True, False))
        t.grabowski_task_start(**args)
        launch.assert_not_called()

    def test_task_dispatch_and_replay(self):
        t, launch, args = self.isolated_dispatch()
        with self.assertRaises(pickup.BureauPickupError):
            t.grabowski_task_start(**{**args, "argv": ["/bin/false"]})
        launch.assert_not_called()
        first = t.grabowski_task_start(**args)["task"]
        self.assertEqual(first["state"], "outcome_unknown")
        prior = t.grabowski_task_start(**args)["task"]
        self.assertEqual(prior["task_id"], first["task_id"])
        self.assertEqual(launch.call_count, 1)
        self.assertEqual(self.live(), self.snap)
        self.assertEqual(t.grabowski_task_find_by_request_id(self.run["dispatch_request_id"]),
                         {"task_id": first["task_id"]})


class BureauPickupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.registry_root = self.root / "bureau"
        self.registry_root.mkdir()
        self.default_registry_binding = pickup._explicit_registry_binding(
            str(self.registry_root)
        )
        self.coordination_root = self.root / "bureau-state"
        self._repair_fixture_counter = 0
        self.patches = [
            mock.patch.object(pickup, "STATE_ROOT", self.root / "state"),
            mock.patch.object(
                pickup, "LEGACY_COORDINATION_ROOT", self.coordination_root
            ),
            mock.patch.object(pickup, "COORDINATION_ROOT", self.coordination_root),
            mock.patch.object(pickup.bureau, "BUREAU_ROOT", self.registry_root),
            mock.patch.object(
                pickup,
                "_canonical_registry_binding",
                return_value=self.default_registry_binding,
            ),
            mock.patch.object(pickup.operator, "_require_operator_mutation"),
            mock.patch.object(pickup.bureau, "_audit"),
            mock.patch.object(
                pickup,
                "_current_registry_revision_proof",
                side_effect=self.current_registry_revision_proof,
            ),
            mock.patch.object(
                pickup,
                "_heartbeat_lease_repair",
                side_effect=self.lease_repair_heartbeat_readback,
            ),
        ]
        for patcher in self.patches:
            patcher.start()

    def tearDown(self) -> None:
        for patcher in reversed(self.patches):
            patcher.stop()
        self.temp.cleanup()

    def _convergence_fixture(self, *, real_leases=False, index_mode=0o644, for_execute=False):
        # The fixture exercises real Git effects, not the runner's installed
        # filters, aliases or global defaults. Git's operator environment
        # deliberately strips inherited GIT_* variables, so isolate both
        # the fixture CLI and the native effect environment explicitly.
        isolated_config = {
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        }
        # The core module may be a forwarding shim. Patch the function's
        # defining module, not a shadow attribute on the shim: nested Git
        # probes resolve their globals in the implementation module.
        import importlib
        git_owner = importlib.import_module(pickup.operator._git_probe_bytes.__module__)
        original_git_environment = git_owner._git_environment
        # The production effect deliberately reduces uncertain exceptions to
        # an error type in its recovery journal. Keep the underlying cause
        # visible in disposable regression failures without changing that
        # production contract or exposing it on successful test runs.
        diagnostics = []

        def trace(fn):
            def invoke(*args, **kwargs):
                try:
                    result = fn(*args, **kwargs)
                except Exception as exc:
                    diagnostics.append(
                        f"{fn.__name__}: {type(exc).__name__}: {exc}"
                    )
                    raise
                if fn.__name__ == "_own_pr_convergence_native_ff":
                    receipt = result.get("branch_mutation", {})
                    diagnostics.append(
                        f"native: returncode={result.get('returncode')!r}, "
                        f"error={receipt.get('error_type')!r}, "
                        f"cleanup={receipt.get('lease_cleanup', {}).get('action')!r}"
                    )
                return result
            return invoke

        original_effect = pickup._own_pr_convergence_effect

        def effect_with_diagnostics(*args, **kwargs):
            diagnostics.clear()
            try:
                if "attempt_lock_fd" in kwargs:
                    return original_effect(*args, **kwargs)
                # Direct effect fixtures simulate the same lifetime as the
                # production caller (through their returned effect boundary).
                with pickup._own_pr_convergence_attempt_lock(args[2]) as fd:
                    return original_effect(*args, **kwargs, attempt_lock_fd=fd)
            except pickup.BureauPickupError as exc:
                if exc.code == "own-pr-convergence-effect-recovery-required" and diagnostics:
                    exc.args = (f"{exc}; fixture diagnostics: {'; '.join(diagnostics[-8:])}",)
                raise

        patches = (
            mock.patch.object(
                pickup, "_own_pr_convergence_native_ff",
                side_effect=trace(pickup._own_pr_convergence_native_ff),
            ),
            mock.patch.object(
                pickup, "_own_pr_convergence_observe",
                side_effect=trace(pickup._own_pr_convergence_observe),
            ),
            *(() if for_execute else (mock.patch.object(
                pickup, "_own_pr_convergence_effect",
                side_effect=effect_with_diagnostics,
            ),)),
            mock.patch.dict(os.environ, isolated_config),
            mock.patch.object(
                git_owner, "_git_environment",
                side_effect=lambda: {**original_git_environment(), **isolated_config},
            ),
        )
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        repo = self.root / "source"
        repo.mkdir()
        workspace = self.root / "retained"
        branch = "bureau/test"

        def git(cwd, *args):
            return subprocess.check_output(
                ["git", "-C", str(cwd), *args], stderr=subprocess.STDOUT,
            ).decode().strip()

        git(repo, "init", "-b", "main")
        git(repo, "config", "user.name", "Test")
        git(repo, "config", "user.email", "test@example.invalid")
        (repo / "file").write_text("before")
        (repo / ".gitignore").write_text("ignored\n")
        git(repo, "add", "file", ".gitignore")
        git(repo, "commit", "-m", "base")
        old = git(repo, "rev-parse", "HEAD")
        git(repo, "worktree", "add", "-b", branch, str(workspace), old)
        (repo / "file").write_text("after")
        (repo / "ignored").write_text("tracked")
        git(repo, "add", "-f", "ignored")
        git(repo, "commit", "-am", "descendant")
        target = git(repo, "rev-parse", "HEAD")
        index = Path(git(workspace, "rev-parse", "--path-format=absolute", "--git-path", "index"))
        index.chmod(index_mode)
        actual = pickup.operator._git_branch_preimage(workspace)
        physical = actual["physical_checkout"]
        intent = self.intent(keys=sorted([
            f"path:{workspace}", f"repo:{repo}:branch:{branch}",
            f"repo:{workspace}:branch:{branch}",
        ]))
        intent["workspace"] = {
            "repository": str(repo), "workspace_path": str(workspace),
            "workspace_branch": branch, "baseline_commit": target,
        }
        continuation = {
            "workspace": intent["workspace"], "repository": "heimgewebe/example",
            "pull_request": 1, "base_oid": old, "head_oid": target,
            "previous_run_id": "BUR-RUN-20260724T110000Z-aaaaaaaaaa",
            "previous_envelope_sha256": "a" * 64,
            "fast_forward": {
                "schema_version": 1, "materialization": pickup.OWN_PR_CONVERGENCE_PROTOCOL,
                "target": target, "preimage": {
                    "head": old, "index_sha256": actual["index_sha256"],
                    "physical_identity": [
                        [physical[key]["path"], physical[key]["device"], physical[key]["inode"]]
                        for key in ("root", "git_dir", "common_dir")
                    ],
                },
            },
        }
        intent["operator_approval"] = {"own_pr_continuation": continuation}
        if for_execute:
            leases = []
        elif real_leases:
            leases = []
            for key in intent["required_resource_keys"]:
                leases.extend(pickup.resources.acquire_resources(
                    intent["lease_owner_id"], [key],
                    purpose="own-PR native convergence regression", ttl_seconds=600,
                )["leases"])
        else:
            leases = [self.lease(key, intent["lease_owner_id"]) for key in intent["required_resource_keys"]]
        acquisition = {
            "schema_version": 1, "run_id": intent["run_id"], "task_id": intent["task_id"],
            "owner_id": intent["lease_owner_id"], "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"], "leases": leases, "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        request = {
            "task_id": intent["task_id"], "registry_root": str(self.registry_root),
            "coordination_root": str(self.coordination_root),
        }
        run_dir = pickup._absolute_path(pickup.STATE_ROOT) / "runs" / intent["run_id"]
        if not for_execute:
            run_dir = pickup._run_directory(intent["run_id"])
            for name, value in (
                ("intent.json", intent), ("acquisition.json", acquisition), ("request.json", request),
            ):
                pickup._write_bound_json(run_dir / name, value)
        prior = {"status": "coordinated", "run": {
            "run_id": continuation["previous_run_id"], "task_id": intent["task_id"],
            "state": "failed", "workspace_path": str(workspace), "workspace_branch": branch,
            "envelope_sha256": continuation["previous_envelope_sha256"],
        }}
        return intent, acquisition, request, run_dir, prior, git, workspace, target, leases


    def _exercise_native_convergence(self, fixture):
        intent, acquisition, request, run_dir, prior, git, path, target, leases = fixture
        live = {row["resource_key"]: row for row in leases}
        branch_key = f"repo:{path}:branch:bureau/test"
        original = live[branch_key]

        def acquire(owner, repo, branch, **kwargs):
            self.assertEqual(intent["lease_owner_id"], owner)
            self.assertEqual(str(path), repo)
            self.assertEqual("bureau/test", branch)
            self.assertTrue((run_dir / pickup.OWN_PR_CONVERGENCE_INTENT_FILE).is_file())
            live[branch_key] = {**original, "metadata_sha256": "c" * 64}
            return {
                "resource_key": branch_key, "lease_origin": "preexisting",
                "lease": live[branch_key], "attempt_binding_sha256": "d" * 64,
                "previous_metadata_sha256": original["metadata_sha256"],
                "previous_expires_at_unix": original["expires_at_unix"],
            }

        def complete(lease):
            self.assertEqual(live[branch_key], lease["lease"])
            live[branch_key] = original
            return {"action": "restored"}

        with (
            mock.patch.object(pickup, "_coordination_status", return_value=prior),
            mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
            mock.patch.object(pickup, "_assert_registry_binding"),
            mock.patch.object(pickup.resources, "inspect_resources",
                              side_effect=lambda keys: {key: live[key] for key in keys}),
            mock.patch.object(pickup.resources, "acquire_branch_mutation_attempt",
                              side_effect=acquire),
            mock.patch.object(pickup.resources, "complete_branch_mutation_attempt",
                              side_effect=complete),
            mock.patch.object(pickup.resources, "release_resources", return_value={"released": []}) as release,
        ):
            try:
                pickup._own_pr_convergence_effect(
                    intent, acquisition, run_dir, request=request,
                    registry_binding=self.default_registry_binding,
                )
            except pickup.BureauPickupError as exc:
                if "own-pr-convergence-not-applied" not in str(exc):
                    raise
                release.assert_called_once()
            else:
                release.assert_not_called()
        self.assertEqual(original, live[branch_key])
        return json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())

    def test_convergence_operator_effect_and_terminal_readback(self):
        fixture = self._convergence_fixture()
        _, _, _, _, _, git, path, target, _ = fixture
        # The actual public generic mutation guard still rejects this command.
        with self.assertRaises(PermissionError):
            pickup.operator._guard_git(
                ["merge", "--ff-only", "--no-autostash", "--no-overwrite-ignore", target],
                path,
            )
        # Exercise the native bound command runner, not a mock Git effect.
        result = self._exercise_native_convergence(fixture)
        self.assertEqual("target", result["outcome"])
        self.assertEqual(target, git(path, "rev-parse", "HEAD"))
        self.assertEqual("after", (path / "file").read_text())
        self.assertEqual("tracked", (path / "ignored").read_text())
        self.assertTrue(result["branch_receipt"]["effect_attempted"])
        index = Path(git(path, "rev-parse", "--path-format=absolute", "--git-path", "index"))
        self.assertEqual(0o644, index.stat().st_mode & 0o777)

    def test_convergence_native_private_index_mode_preserved(self):
        fixture = self._convergence_fixture(index_mode=0o600)
        _, _, _, _, _, git, path, target, _ = fixture
        result = self._exercise_native_convergence(fixture)
        self.assertEqual("target", result["outcome"])
        self.assertEqual(target, git(path, "rev-parse", "HEAD"))
        index = Path(git(path, "rev-parse", "--path-format=absolute", "--git-path", "index"))
        self.assertEqual(0o600, index.stat().st_mode & 0o777)

    def test_convergence_native_ignored_collision_preserves_file(self):
        fixture = self._convergence_fixture()
        _, _, _, _, _, git, path, _, _ = fixture
        old = git(path, "rev-parse", "HEAD")
        (path / "ignored").write_text("preserve")
        result = self._exercise_native_convergence(fixture)
        self.assertEqual("preimage", result["outcome"])
        self.assertTrue(result["branch_receipt"]["effect_attempted"])
        self.assertEqual(old, git(path, "rev-parse", "HEAD"))
        self.assertEqual("preserve", (path / "ignored").read_text())
        self.assertEqual("before", (path / "file").read_text())

    def test_convergence_native_configured_filter_refused_before_dispatch(self):
        fixture = self._convergence_fixture()
        _, _, _, _, _, git, path, _, _ = fixture
        old = git(path, "rev-parse", "HEAD")
        # No external helper should run merely because a filter is configured.
        git(path, "config", "filter.untrusted.clean", "false")
        with mock.patch.object(pickup.operator, "_run") as effect:
            with self.assertRaisesRegex(pickup.BureauPickupError, "helper-config"):
                self._exercise_native_convergence(fixture)
            effect.assert_not_called()
        self.assertFalse((fixture[3] / pickup.OWN_PR_CONVERGENCE_INTENT_FILE).exists())
        self.assertEqual(old, git(path, "rev-parse", "HEAD"))
        self.assertEqual("before", (path / "file").read_text())

    def test_convergence_observation_refuses_filter_before_status(self):
        fixture = self._convergence_fixture()
        intent, _, _, _, _, git, path, _, _ = fixture
        plan = pickup._own_pr_convergence_plan(intent)
        git_dir = Path(git(path, "rev-parse", "--path-format=absolute", "--git-common-dir"))
        info = git_dir / "info"
        info.mkdir(exist_ok=True)
        (info / "attributes").write_text("file filter=probe\n")
        marker = self.root / "filter-ran"
        git(path, "config", "filter.probe.clean", f"sh -c 'printf x >> {marker}; cat'")
        stamp = time.time_ns() + 2_000_000_000
        os.utime(path / "file", ns=(stamp, stamp))
        with self.assertRaisesRegex(pickup.BureauPickupError, "helper-config"):
            pickup._own_pr_convergence_observe(plan)
        self.assertFalse(marker.exists())

    def test_convergence_native_signature_policy_refused_before_dispatch(self):
        fixture = self._convergence_fixture()
        _, _, _, _, _, git, path, _, _ = fixture
        old = git(path, "rev-parse", "HEAD")
        git(path, "config", "merge.verifySignatures", "true")
        git(path, "config", "gpg.program", "false")
        with mock.patch.object(pickup.operator, "_run", wraps=pickup.operator._run) as effect:
            result = self._exercise_native_convergence(fixture)
            self.assertEqual(0, effect.call_count)
        self.assertEqual("preimage", result["outcome"])
        self.assertFalse(result["branch_receipt"]["effect_attempted"])
        self.assertEqual("own-pr-convergence-native-signature-config",
                         result["branch_receipt"]["error_type"])
        self.assertEqual(old, git(path, "rev-parse", "HEAD"))

    def test_convergence_native_explicit_false_signature_policy(self):
        fixture = self._convergence_fixture()
        _, _, _, _, _, git, path, target, _ = fixture
        git(path, "config", "merge.verifySignatures", "false")
        result = self._exercise_native_convergence(fixture)
        self.assertEqual("target", result["outcome"])
        self.assertEqual(target, git(path, "rev-parse", "HEAD"))

    def _assert_private_context_policy_refused(self, config, reason):
        fixture = self._convergence_fixture()
        _, _, _, _, _, git, path, _, _ = fixture
        old = git(path, "rev-parse", "HEAD")
        conf = self.root / "conditional-config"
        conf.write_text(config)
        git(path, "config", "includeIf.gitdir:**/own-pr-ff-*.path", str(conf))
        with mock.patch.object(pickup.operator, "_run", wraps=pickup.operator._run) as effect:
            result = self._exercise_native_convergence(fixture)
            self.assertEqual(0, effect.call_count)
        self.assertEqual("preimage", result["outcome"])
        self.assertFalse(result["branch_receipt"]["effect_attempted"])
        self.assertEqual("own-pr-convergence-native-" + reason,
                         result["branch_receipt"]["error_type"])
        self.assertEqual(old, git(path, "rev-parse", "HEAD"))

    def test_convergence_native_private_signature_before_dispatch(self):
        self._assert_private_context_policy_refused(
            "[merge]\nverifySignatures = true\n", "signature-config",
        )

    def test_convergence_native_private_filter_before_dispatch(self):
        self._assert_private_context_policy_refused(
            '[filter "private"]\nclean = false\n', "helper-config",
        )

    def _assert_prepared_index_preserved_after_ref_commit(self, failure):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, target, leases = fixture
            index = Path(git(path, "rev-parse", "--path-format=absolute", "--git-path", "index"))
            lock = index.with_name("index.lock")
            old_index = hashlib.sha256(index.read_bytes()).hexdigest()
            real_replace = os.replace
            real_run = subprocess.run
            prepared = []

            def fail_publish(src, dst, *args, **kwargs):
                if (failure == "publish" and src == "index.lock" and dst == "index"
                        and kwargs.get("src_dir_fd") is not None):
                    prepared.append(hashlib.sha256(lock.read_bytes()).hexdigest())
                    raise OSError("synthetic index publication failure")
                return real_replace(src, dst, *args, **kwargs)

            def fail_readback(argv, *args, **kwargs):
                if (failure == "readback"
                        and list(argv)[-3:] == ["rev-parse", "--verify", "refs/heads/bureau/test"]):
                    prepared.append(hashlib.sha256(lock.read_bytes()).hexdigest())
                    raise subprocess.TimeoutExpired(argv, timeout=1)
                return real_run(argv, *args, **kwargs)

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.os, "replace", side_effect=fail_publish),
                mock.patch.object(pickup.subprocess, "run", side_effect=fail_readback),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            self.assertEqual(target, git(path, "rev-parse", "HEAD"))
            self.assertEqual(1, len(prepared))
            self.assertNotEqual(old_index, prepared[0])
            self.assertEqual(old_index, hashlib.sha256(index.read_bytes()).hexdigest())
            self.assertTrue(lock.exists())
            self.assertEqual(prepared[0], hashlib.sha256(lock.read_bytes()).hexdigest())
            evidence = json.loads((run_dir / "own-pr-convergence-prepared-index.json").read_text())
            self.assertEqual(prepared[0], evidence["prepared_index_sha256"])
            self.assertEqual(target, evidence["target"])
            self.assertEqual(lock.stat().st_ino, evidence["inode"])
            self.assertEqual("unknown", json.loads(
                (run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())["outcome"])
            active = pickup.resources.inspect_resources(intent["required_resource_keys"])
            branch_key = f"repo:{path}:branch:bureau/test"
            original = {row["resource_key"]: row for row in leases}
            self.assertNotEqual(original[branch_key]["metadata_sha256"],
                                active[branch_key]["metadata_sha256"])

    def test_convergence_native_preserves_prepared_index_after_ref_commit(self):
        self._assert_prepared_index_preserved_after_ref_commit("publish")

    def test_convergence_native_preserves_prepared_index_after_readback_timeout(self):
        self._assert_prepared_index_preserved_after_ref_commit("readback")

    def test_convergence_native_predispatch_denial_no_marker(self):
        intent, acquisition, request, run_dir, prior, git, path, _, leases = (
            self._convergence_fixture()
        )
        old = git(path, "rev-parse", "HEAD")
        with (
            mock.patch.object(pickup, "_coordination_status", return_value=prior),
            mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
            mock.patch.object(pickup.operator, "_require_operator_mutation",
                              side_effect=PermissionError("blocked")),
            mock.patch.object(pickup.resources, "inspect_resources",
                              return_value={row["resource_key"]: row for row in leases}),
            mock.patch.object(pickup.resources, "release_resources", return_value={"released": []}) as release,
        ):
            with self.assertRaises(PermissionError):
                pickup._own_pr_convergence_effect(
                    intent, acquisition, run_dir, request=request,
                    registry_binding=self.default_registry_binding,
                )
            release.assert_called_once()
        self.assertFalse((run_dir / pickup.OWN_PR_CONVERGENCE_INTENT_FILE).exists())
        self.assertEqual(old, git(path, "rev-parse", "HEAD"))


    def test_convergence_native_real_lease_overlay_and_disjoint_writer(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, target, leases = fixture
            original = {row["resource_key"]: row for row in leases}
            branch_key = f"repo:{path}:branch:bureau/test"
            real_run = pickup.operator._run
            disjoint = f"repo:{self.root / 'source'}:branch:independent"
            other_owner = "operator:independent-test"

            def run(*args, **kwargs):
                active = pickup.resources.inspect_resources(intent["required_resource_keys"])
                self.assertNotEqual(original[branch_key]["metadata_sha256"],
                                    active[branch_key]["metadata_sha256"])
                # No shared SQLite write transaction is held across Git.
                pickup.resources.acquire_resources(
                    other_owner, [disjoint], purpose="independent writer regression",
                    ttl_seconds=120,
                )
                pickup.resources.release_resources(other_owner, [disjoint])
                return real_run(*args, **kwargs)

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.operator, "_run", side_effect=run) as effect,
            ):
                pickup._own_pr_convergence_effect(
                    intent, acquisition, run_dir, request=request,
                    registry_binding=self.default_registry_binding,
                )
                effect.assert_called_once()
            self.assertEqual(target, git(path, "rev-parse", "HEAD"))
            self.assertEqual(original, pickup.resources.inspect_resources(intent["required_resource_keys"]))

    def test_convergence_predispatch_foreign_index_lock_restores_overlay(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture
            old = git(path, "rev-parse", "HEAD")
            original = {row["resource_key"]: row for row in leases}
            lock = Path(git(path, "rev-parse", "--path-format=absolute", "--git-path", "index.lock"))
            acquire = pickup.resources.acquire_branch_mutation_attempt

            def acquire_then_lock(*args, **kwargs):
                lease = acquire(*args, **kwargs)
                lock.write_bytes(b"foreign lock")
                return lease

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.resources, "acquire_branch_mutation_attempt",
                                  side_effect=acquire_then_lock),
                mock.patch.object(pickup.operator, "_run") as dispatch,
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
                dispatch.assert_not_called()
            self.assertEqual(b"foreign lock", lock.read_bytes())
            self.assertEqual(old, git(path, "rev-parse", "HEAD"))
            self.assertEqual("before", (path / "file").read_text())
            self.assertEqual(original, pickup.resources.inspect_resources(intent["required_resource_keys"]))
            result = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
            self.assertEqual("unknown", result["outcome"])
            self.assertEqual("own-pr-convergence-native-predispatch-failed", result["error_type"])
            # The foreign lock remains untouched; only its owner removes it.
            lock.unlink()
            missing = {"status": "rejected", "code": "state-error",
                       "detail": f"unknown run {intent['run_id']}"}
            with mock.patch.object(pickup, "_coordination_status", return_value=missing):
                pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
            self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))
            self.assertEqual(old, git(path, "rev-parse", "HEAD"))

    def test_convergence_terminal_overlay_recovery_after_cleanup_failure(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, target, _ = fixture
            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.resources, "complete_branch_mutation_attempt",
                                  side_effect=RuntimeError("controller failed before cleanup")),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            self.assertEqual(target, git(path, "rev-parse", "HEAD"))
            self.assertEqual("", git(path, "status", "--porcelain"))
            missing = {"status": "rejected", "code": "state-error",
                       "detail": f"unknown run {intent['run_id']}"}
            active = pickup.resources.list_resources(owner_id=intent["lease_owner_id"])
            future = max(row["expires_at_unix"] for row in active) + 1
            with (
                mock.patch.object(pickup.resources.time, "time", return_value=future),
                mock.patch.object(pickup, "_coordination_status", return_value=missing),
                mock.patch.object(pickup.resources, "complete_branch_mutation_attempt",
                                  wraps=pickup.resources.complete_branch_mutation_attempt) as complete,
                mock.patch.object(pickup.operator, "_run") as dispatch,
            ):
                self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))
                # Do not settle a drifted target or a foreign task's attempt.
                with self.assertRaisesRegex(pickup.BureauPickupError, "overlapping-journal"):
                    pickup._own_pr_convergence_pending_guard(
                        {**request, "task_id": "unrelated-task"}, self.default_registry_binding,
                        selected_resource_keys=[f"path:{path}"],
                    )
                (path / "file").write_text("unverified local change")
                with self.assertRaises(pickup.BureauPickupError):
                    pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
                complete.assert_not_called()
                (path / "file").write_text("after")
                pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
                complete.assert_called_once()
                dispatch.assert_not_called()
                # A settled recovery is replay-safe.
                pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
                complete.assert_called_once()
            self.assertEqual([], pickup.resources.list_resources(
                owner_id=intent["lease_owner_id"], include_expired=True,
            ))
            self.assertEqual(target, git(path, "rev-parse", "HEAD"))
            self.assertEqual("", git(path, "status", "--porcelain"))
            recovery = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RECOVERY_FILE).read_text())
            self.assertEqual("target", recovery["outcome"])

    def test_convergence_native_interruption_retains_real_attempt_overlay(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture
            old = git(path, "rev-parse", "HEAD")
            original = {row["resource_key"]: row for row in leases}
            branch_key = f"repo:{path}:branch:bureau/test"

            def interrupted(*args, **kwargs):
                (path / "file").write_text("partial")
                raise RuntimeError("interrupted native process")

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.operator, "_run", side_effect=interrupted),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            active = pickup.resources.inspect_resources(intent["required_resource_keys"])
            self.assertNotEqual(original[branch_key]["metadata_sha256"],
                                active[branch_key]["metadata_sha256"])
            self.assertEqual(old, git(path, "rev-parse", "HEAD"))
            self.assertEqual("partial", (path / "file").read_text())
            result = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
            self.assertEqual("unknown", result["outcome"])



    def test_convergence_native_same_checkout_head_race_cannot_retarget(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, target, leases = fixture
            old = git(path, "rev-parse", "HEAD")
            git(path, "branch", "foreign", old)
            real_run = pickup.operator._run

            def race(*args, **kwargs):
                # These are real competing Git commands during the effect,
                # not mocks of the native ref or index transaction.
                for argv in (
                    ["symbolic-ref", "HEAD", "refs/heads/foreign"],
                    ["symbolic-ref", "refs/heads/bureau/test", "refs/heads/foreign"],
                    ["switch", "foreign"],
                    ["update-ref", "refs/heads/bureau/test", target, old],
                ):
                    attempted = subprocess.run(
                        ["git", "-C", str(path), *argv], capture_output=True, check=False,
                    )
                    self.assertNotEqual(0, attempted.returncode, argv)
                self.assertEqual("refs/heads/bureau/test", git(path, "symbolic-ref", "HEAD"))
                return real_run(*args, **kwargs)

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.operator, "_run", side_effect=race) as effect,
            ):
                pickup._own_pr_convergence_effect(
                    intent, acquisition, run_dir, request=request,
                    registry_binding=self.default_registry_binding,
                )
                effect.assert_called_once()
            self.assertEqual(old, git(path, "rev-parse", "foreign"))
            self.assertEqual(target, git(path, "rev-parse", "refs/heads/bureau/test"))
            self.assertEqual("refs/heads/bureau/test", git(path, "symbolic-ref", "HEAD"))
            self.assertEqual("", git(path, "status", "--porcelain=v1"))
            self.assertEqual("after", (path / "file").read_text())
            self.assertEqual("tracked", (path / "ignored").read_text())
            self.assertEqual(
                {row["resource_key"]: row for row in leases},
                pickup.resources.inspect_resources(intent["required_resource_keys"]),
            )


    def test_convergence_native_aborted_ref_transaction_keeps_partial_effect(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, target, leases = fixture
            old = git(path, "rev-parse", "HEAD")
            git(path, "branch", "foreign", old)
            real_popen = subprocess.Popen
            real_run = pickup.operator._run
            transactions = []

            def observe_popen(argv, *args, **kwargs):
                child = real_popen(argv, *args, **kwargs)
                if list(argv)[-2:] == ["update-ref", "--stdin"]:
                    transactions.append(child)
                return child

            def abort_after_merge(*args, **kwargs):
                result = real_run(*args, **kwargs)
                self.assertEqual(0, result["returncode"])
                self.assertEqual(1, len(transactions))
                transaction = transactions[0]
                transaction.stdin.write(b"abort\n")
                self.assertEqual(b"abort: ok\n", transaction.stdout.readline())
                transaction.stdin.close()
                self.assertEqual(0, transaction.wait(timeout=5))
                return result

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.subprocess, "Popen", side_effect=observe_popen),
                mock.patch.object(pickup.operator, "_run", side_effect=abort_after_merge),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            self.assertEqual(old, git(path, "rev-parse", "refs/heads/bureau/test"))
            self.assertEqual(old, git(path, "rev-parse", "foreign"))
            self.assertEqual("after", (path / "file").read_text())
            self.assertNotEqual("", git(path, "status", "--porcelain=v1"))
            self.assertEqual(
                "unknown",
                json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())["outcome"],
            )
            active = pickup.resources.inspect_resources(intent["required_resource_keys"])
            branch_key = f"repo:{path}:branch:bureau/test"
            original = {row["resource_key"]: row for row in leases}
            self.assertNotEqual(original[branch_key]["metadata_sha256"],
                                active[branch_key]["metadata_sha256"])


    def test_convergence_native_foreign_lock_mode_drift_retains_attempt(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture
            old = git(path, "rev-parse", "HEAD")
            index = Path(git(path, "rev-parse", "--path-format=absolute", "--git-path", "index"))
            lock = index.with_name("index.lock")
            real_run = pickup.operator._run

            def change_lock_mode(*args, **kwargs):
                result = real_run(*args, **kwargs)
                self.assertEqual(0, result["returncode"])
                lock.chmod(0o644)
                return result

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.operator, "_run", side_effect=change_lock_mode),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            self.assertEqual(old, git(path, "rev-parse", "HEAD"))
            self.assertTrue(lock.is_file())
            self.assertEqual(0o644, lock.stat().st_mode & 0o777)
            result = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
            self.assertEqual("unknown", result["outcome"])
            original = {row["resource_key"]: row for row in leases}
            active = pickup.resources.inspect_resources(intent["required_resource_keys"])
            branch_key = f"repo:{path}:branch:bureau/test"
            self.assertNotEqual(original[branch_key]["metadata_sha256"],
                                active[branch_key]["metadata_sha256"])

    def test_convergence_native_replaced_path_never_retargets_effect(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture
            original = {row["resource_key"]: row for row in leases}
            branch_key = f"repo:{path}:branch:bureau/test"
            displaced = path.with_name("displaced")
            real_run = pickup.operator._run

            def replace_path(*args, **kwargs):
                path.rename(displaced)
                path.mkdir()
                (path / "file").write_text("replacement")
                return real_run(*args, **kwargs)

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.operator, "_run", side_effect=replace_path),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            self.assertEqual("replacement", (path / "file").read_text())
            self.assertFalse((path / "ignored").exists())
            self.assertEqual("after", (displaced / "file").read_text())
            active = pickup.resources.inspect_resources(intent["required_resource_keys"])
            self.assertNotEqual(original[branch_key]["metadata_sha256"],
                                active[branch_key]["metadata_sha256"])
            result = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
            self.assertEqual("unknown", result["outcome"])

    def test_convergence_partial_effect_retains_leases_and_blocks_retry(self):
        intent, acquisition, request, run_dir, prior, git, path, target, leases = (
            self._convergence_fixture()
        )

        def interrupted(*args, **kwargs):
            (path / "file").write_text("partial")
            raise RuntimeError("interrupted Git")

        with (
            mock.patch.object(pickup, "_coordination_status", return_value=prior),
            mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
            mock.patch.object(pickup, "_assert_registry_binding"),
            mock.patch.object(pickup.resources, "inspect_resources",
                              return_value={row["resource_key"]: row for row in leases}),
            mock.patch.object(pickup.resources, "release_resources") as release,
            mock.patch.object(pickup, "_own_pr_convergence_native_ff", side_effect=interrupted) as effect,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                pickup._own_pr_convergence_effect(
                    intent, acquisition, run_dir, request=request,
                    registry_binding=self.default_registry_binding,
                )
            with self.assertRaisesRegex(pickup.BureauPickupError, "existing-attempt"):
                pickup._own_pr_convergence_effect(
                    intent, acquisition, run_dir, request=request,
                    registry_binding=self.default_registry_binding,
                )
            effect.assert_called_once()
            release.assert_not_called()
        self.assertEqual("partial", (path / "file").read_text())
        result = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
        self.assertEqual("unknown", result["outcome"])
        missing = {"status": "rejected", "code": "state-error",
                   "detail": f"unknown run {intent['run_id']}"}
        with (
            mock.patch.object(pickup, "_coordination_status", return_value=missing),
            mock.patch.object(pickup, "_own_pr_convergence_process_gone", return_value=True),
            mock.patch.object(pickup.resources, "list_resources", return_value=leases),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "partial-checkout"):
                pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
            # Implicit queue selection must pass the selected task through
            # the same marker-aware gate before acquiring any new leases.
            with self.assertRaisesRegex(pickup.BureauPickupError, "partial-checkout"):
                pickup._own_pr_convergence_pending_guard(
                    {**request, "task_id": None}, self.default_registry_binding,
                    selected_task_id=intent["task_id"],
                )
            release.assert_not_called()

    def test_convergence_corrupt_foreign_marker_is_task_scoped(self):
        fixture = self._convergence_fixture()
        intent, _, request, run_dir, _, _, _, _, _ = fixture
        marker = run_dir / pickup.OWN_PR_CONVERGENCE_INTENT_FILE
        marker.write_text("{invalid")
        marker.chmod(0o600)
        with (
            mock.patch.object(pickup, "_coordination_status") as status,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            pickup._own_pr_convergence_pending_guard(
                {**request, "task_id": "unrelated-task"}, self.default_registry_binding,
            )
            with self.assertRaisesRegex(pickup.BureauPickupError, "own-pr-convergence-intent-invalid"):
                pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
            status.assert_not_called()
            release.assert_not_called()

    def test_convergence_lost_response_recovers_clean_target(self):
        # A lost response after native completion (including restoration of
        # the attempt overlay) is recoverable. An interrupted native overlay
        # is deliberately not automatically released by the pending guard.
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, target, leases = fixture
            native = pickup._own_pr_convergence_native_ff

            def lost(*args, **kwargs):
                result = native(*args, **kwargs)
                self.assertEqual(0, result["returncode"])
                self.assertEqual("restored", result["branch_mutation"]["lease_cleanup"]["action"])
                raise RuntimeError("response lost after completed native effect")

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup, "_own_pr_convergence_native_ff", side_effect=lost) as effect,
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
                effect.assert_called_once()
            self.assertEqual(target, git(path, "rev-parse", "HEAD"))
            self.assertEqual({row["resource_key"]: row for row in leases},
                             pickup.resources.inspect_resources(intent["required_resource_keys"]))
            missing = {"status": "rejected", "code": "state-error",
                       "detail": f"unknown run {intent['run_id']}"}
            marker = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_INTENT_FILE).read_text())
            self.assertFalse(pickup._own_pr_convergence_process_gone(marker["process_identity"]))
            with mock.patch.object(pickup, "_coordination_status", return_value=missing):
                # Another invocation must not recover while the original
                # attempt is between effect completion and claim commit.
                with pickup._own_pr_convergence_attempt_lock(run_dir):
                    with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                        pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
                    self.assertEqual({row["resource_key"]: row for row in leases},
                                     pickup.resources.inspect_resources(intent["required_resource_keys"]))
                # Real same-process recovery; the server stays alive.
                pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
            self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))
            recovery = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RECOVERY_FILE).read_text())
            self.assertEqual("target", recovery["outcome"])
            self.assertEqual(target, git(path, "rev-parse", "HEAD"))

    def test_convergence_legacy_marker_still_requires_dead_controller(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture
            native = pickup._own_pr_convergence_native_ff

            def lost(*args, **kwargs):
                result = native(*args, **kwargs)
                self.assertEqual(0, result["returncode"])
                raise RuntimeError("response lost")

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup, "_own_pr_convergence_native_ff", side_effect=lost),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            # Manufacture the historical journal schema in this disposable fixture.
            marker_path = run_dir / pickup.OWN_PR_CONVERGENCE_INTENT_FILE
            marker = json.loads(marker_path.read_text())
            del marker["attempt_lock"]
            marker_path.write_text(json.dumps(marker))
            result_path = run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE
            result = json.loads(result_path.read_text())
            result["intent_sha256"] = pickup._sha256(marker)
            result_path.write_text(json.dumps(result))
            missing = {"status": "rejected", "code": "state-error",
                       "detail": f"unknown run {intent['run_id']}"}
            with mock.patch.object(pickup, "_coordination_status", return_value=missing):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
                self.assertEqual({row["resource_key"]: row for row in leases},
                                 pickup.resources.inspect_resources(intent["required_resource_keys"]))
                with mock.patch.object(pickup, "_own_pr_convergence_process_gone", return_value=True):
                    pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
            self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))

    def _assert_convergence_acquire_failure(self, *, acquired_before_error):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture
            old = git(path, "rev-parse", "HEAD")
            original = {row["resource_key"]: row for row in leases}
            acquire = pickup.resources.acquire_branch_mutation_attempt

            def failed_acquire(*args, **kwargs):
                if acquired_before_error:
                    acquire(*args, **kwargs)
                raise RuntimeError("acquire response unavailable")

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.resources, "acquire_branch_mutation_attempt",
                                  side_effect=failed_acquire),
                mock.patch.object(pickup.operator, "_run") as dispatch,
            ):
                error = "effect-recovery-required" if acquired_before_error else "not-applied"
                with self.assertRaisesRegex(pickup.BureauPickupError, error):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
                dispatch.assert_not_called()
            self.assertEqual(old, git(path, "rev-parse", "HEAD"))
            self.assertEqual("", git(path, "status", "--porcelain"))
            result = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
            self.assertEqual("unknown" if acquired_before_error else "preimage", result["outcome"])
            active = pickup.resources.inspect_resources(intent["required_resource_keys"])
            if acquired_before_error:
                self.assertEqual(set(original), set(active))
                key = f"repo:{path}:branch:bureau/test"
                self.assertNotEqual(original[key]["metadata_sha256"], active[key]["metadata_sha256"])
            else:
                self.assertEqual({}, active)

    def test_convergence_acquire_refusal_proves_preimage_and_releases(self):
        self._assert_convergence_acquire_failure(acquired_before_error=False)

    def test_convergence_acquire_lost_response_retains_overlay(self):
        self._assert_convergence_acquire_failure(acquired_before_error=True)

    def test_convergence_expired_uncertain_journal_blocks_overlapping_task(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture

            def interrupted(*args, **kwargs):
                (path / "file").write_text("partial")
                raise RuntimeError("interrupted native process")

            with (
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.operator, "_run", side_effect=interrupted),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "effect-recovery-required"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
            missing = {"status": "rejected", "code": "state-error",
                       "detail": f"unknown run {intent['run_id']}"}
            active = pickup.resources.list_resources(owner_id=intent["lease_owner_id"])
            future = max(row["expires_at_unix"] for row in active) + 1
            foreign = {**request, "task_id": "unrelated-task"}
            with (
                mock.patch.object(pickup.resources.time, "time", return_value=future),
                mock.patch.object(pickup, "_coordination_status", return_value=missing),
                mock.patch.object(pickup.resources, "release_resources",
                                  wraps=pickup.resources.release_resources) as release,
            ):
                self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))
                for keys in ([f"path:{path}"], [f"path:{path / 'file'}"],
                             [f"repo:{path}:branch:bureau/test"],
                             [f"repo:{path}"], [f"repo:{self.root / 'source'}"],
                             [f"path:{self.root / 'source' / '.git'}"]):
                    with self.assertRaisesRegex(pickup.BureauPickupError, "overlapping-journal"):
                        pickup._own_pr_convergence_pending_guard(
                            foreign, self.default_registry_binding, selected_resource_keys=keys,
                        )
                pickup._own_pr_convergence_pending_guard(
                    foreign, self.default_registry_binding,
                    selected_resource_keys=[f"path:{self.root / 'disjoint'}"],
                )
                pickup._own_pr_convergence_pending_guard(
                    foreign, self.default_registry_binding,
                    selected_resource_keys=[f"repo:{self.root / 'source'}:branch:independent"],
                )
                release.assert_not_called()
                # Exact scoped acquisition itself would reclaim the expired
                # key; the preceding journal gate is therefore necessary.
                observed = pickup.resources.acquire_resources(
                    "foreign-regression-owner", [f"path:{path}"],
                    purpose="disposable expiry counterexample", ttl_seconds=60,
                )
                self.assertEqual("foreign-regression-owner", observed["leases"][0]["owner_id"])
            self.assertEqual("partial", (path / "file").read_text())

    def _assert_execute_own_pr_convergence(self, *, commit_applied, device_drift=False):
        # The real execute entrypoint owns the lock, journal and acquisition.
        # Only the external Bureau/GitHub observations are simulated.
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(for_execute=True)
            intent, _, _, run_dir, prior, git, path, target, _ = fixture
            self.assertFalse(run_dir.exists())
            self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))
            committed = False
            missing = {"status": "rejected", "code": "state-error",
                       "detail": f"unknown run {intent['run_id']}"}

            def status(run_id, **kwargs):
                if run_id == prior["run"]["run_id"]:
                    return prior
                self.assertEqual(intent["run_id"], run_id)
                return self.coordinated_status(intent) if committed else missing

            def commit(actual, request, journal):
                nonlocal committed
                self.assertEqual(intent, actual)
                self.assertEqual(run_dir, journal)
                self.assertEqual(target, git(path, "rev-parse", "HEAD"))
                self.assertEqual("", git(path, "status", "--porcelain"))
                marker = json.loads((journal / pickup.OWN_PR_CONVERGENCE_INTENT_FILE).read_text())
                result = json.loads((journal / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
                self.assertEqual("target", result["outcome"])
                self.assertEqual(pickup._sha256(marker), result["intent_sha256"])
                before = pickup.resources.inspect_resources(intent["required_resource_keys"])
                self.assertEqual(set(intent["required_resource_keys"]), set(before))
                # Exercise a separate open of the real directory at the
                # precise effect/claim boundary, without injecting any lock.
                with self.assertRaises(pickup.BureauPickupError) as denied:
                    pickup._own_pr_convergence_pending_guard(request, self.default_registry_binding)
                self.assertEqual("own-pr-convergence-effect-recovery-required", denied.exception.code)
                self.assertTrue(denied.exception.details["attempt_in_flight"])
                self.assertEqual(before, pickup.resources.inspect_resources(intent["required_resource_keys"]))
                committed = commit_applied
                if commit_applied:
                    return {"status": "claimed", "run": {"run_id": intent["run_id"]}}
                return {"status": "rejected", "effect_started": False, "ambiguity": False}

            with (
                mock.patch.object(pickup, "_claim_intent_or_closeout",
                                  return_value=({"status": "claim-intent", "intent": intent}, None)),
                mock.patch.object(pickup, "_coordination_status", side_effect=status),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_commit_claim", side_effect=commit) as commit_call,
            ):
                if commit_applied:
                    result = pickup.grabowski_bureau_pickup_execute(self.request(lease_ttl_seconds=600))
                    self.assertEqual("claimed", result["status"])
                    self.assertEqual(set(intent["required_resource_keys"]),
                                     set(pickup.resources.inspect_resources(intent["required_resource_keys"])))
                else:
                    with self.assertRaisesRegex(pickup.BureauPickupError, "claim-commit-not-applied"):
                        pickup.grabowski_bureau_pickup_execute(self.request(lease_ttl_seconds=600))
                    self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))
                commit_call.assert_called_once()
                stored_request = json.loads((run_dir / "request.json").read_text())
                pickup._own_pr_convergence_pending_guard(stored_request, self.default_registry_binding)
                if device_drift:
                    self.assertFalse(commit_applied)
                    identity = pickup._own_pr_convergence_attempt_identity
                    observed = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_INTENT_FILE).read_text())["attempt_lock"]
                    def remounted(path, fd):
                        current = identity(path, fd)
                        self.assertEqual(observed, current)
                        return {**current, "device": current["device"] + 1}
                    with (
                        mock.patch.object(pickup, "_own_pr_convergence_attempt_identity", side_effect=remounted),
                        mock.patch.object(pickup.resources, "release_resources") as release,
                        mock.patch.object(pickup, "_own_pr_convergence_native_ff") as dispatch,
                    ):
                        # A completed effect with proven compensation is history,
                        # even when Linux assigns a different st_dev on remount.
                        pickup._own_pr_convergence_pending_guard(stored_request, self.default_registry_binding)
                        # Same restriction applies to an overlapping new task.
                        pickup._own_pr_convergence_pending_guard(
                            {**stored_request, "task_id": "unrelated-task"},
                            self.default_registry_binding,
                            selected_resource_keys=intent["required_resource_keys"],
                        )
                        acquisition = json.loads((run_dir / "acquisition.json").read_text())
                        with mock.patch.object(pickup.resources, "list_resources", return_value=acquisition["leases"]):
                            with self.assertRaisesRegex(pickup.BureauPickupError, "attempt-directory-drift"):
                                pickup._own_pr_convergence_pending_guard(stored_request, self.default_registry_binding)
                        result_path = run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE
                        saved = result_path.read_bytes()
                        result = json.loads(saved)
                        result["outcome"] = "unknown"
                        try:
                            result_path.write_text(json.dumps(result))
                            with self.assertRaisesRegex(pickup.BureauPickupError, "attempt-directory-drift"):
                                pickup._own_pr_convergence_pending_guard(stored_request, self.default_registry_binding)
                        finally:
                            result_path.write_bytes(saved)
                        release.assert_not_called()
                        dispatch.assert_not_called()
            self.assertEqual(target, git(path, "rev-parse", "HEAD"))
            # The actual execute lifetime ended and the descriptor is free.
            with pickup._own_pr_convergence_attempt_lock(run_dir):
                pass

    def test_convergence_execute_claims_real_target_with_attempt_lock(self):
        self._assert_execute_own_pr_convergence(commit_applied=True)

    def test_convergence_execute_commit_refusal_compensates_after_target(self):
        self._assert_execute_own_pr_convergence(commit_applied=False)

    def test_convergence_terminal_journal_survives_device_renumbering(self):
        self._assert_execute_own_pr_convergence(commit_applied=False, device_drift=True)

    def test_convergence_protected_plan_refused_before_acquisition(self):
        fixture = self._convergence_fixture(for_execute=True)
        intent, _, _, run_dir, _, _, _, _, _ = fixture
        for branch in ("main", "master"):
            intent["workspace"]["workspace_branch"] = branch
            with (
                mock.patch.object(pickup, "_claim_intent_or_closeout",
                                  return_value=({"status": "claim-intent", "intent": intent}, None)),
                mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "own-pr-convergence-plan-invalid"):
                    pickup.grabowski_bureau_pickup_execute(self.request())
                acquire.assert_not_called()
            self.assertFalse(run_dir.exists())

    def test_convergence_predispatch_budget_refusal_proves_preimage(self):
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            fixture = self._convergence_fixture(real_leases=True)
            intent, acquisition, request, run_dir, prior, git, path, _, leases = fixture
            old = git(path, "rev-parse", "HEAD")
            clock = [time.time()]
            write = pickup._write_bound_json

            def advance_after_marker(path, value):
                digest = write(path, value)
                if path.name == pickup.OWN_PR_CONVERGENCE_INTENT_FILE:
                    clock[0] = min(row["expires_at_unix"] for row in leases) - 120
                return digest

            with (
                mock.patch.object(pickup.time, "time", side_effect=lambda: clock[0]),
                mock.patch.object(pickup, "_write_bound_json", side_effect=advance_after_marker),
                mock.patch.object(pickup, "_coordination_status", return_value=prior),
                mock.patch.object(pickup, "_own_pr_convergence_pr_guard"),
                mock.patch.object(pickup, "_assert_registry_binding"),
                mock.patch.object(pickup.resources, "acquire_branch_mutation_attempt") as acquire,
                mock.patch.object(pickup.operator, "_run") as dispatch,
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "own-pr-convergence-not-applied"):
                    pickup._own_pr_convergence_effect(
                        intent, acquisition, run_dir, request=request,
                        registry_binding=self.default_registry_binding,
                    )
                acquire.assert_not_called()
                dispatch.assert_not_called()
                self.assertEqual([], pickup.resources.list_resources(owner_id=intent["lease_owner_id"]))
            self.assertEqual(old, git(path, "rev-parse", "HEAD"))
            result = json.loads((run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE).read_text())
            self.assertEqual("preimage", result["outcome"])

    def test_convergence_pr_guard_rejects_identity_drift(self):
        fixture = self._convergence_fixture()
        plan = pickup._own_pr_convergence_plan(fixture[0])
        observed = {
            "state": "open",
            "head": {"sha": plan["target"], "ref": plan["branch"],
                     "repo": plan["repository"]},
            "base": {"sha": plan["base_oid"], "ref": "main",
                     "repo": plan["repository"]},
        }

        def response(value, **overrides):
            return {"returncode": 0, "stdout_truncated": False,
                    "stdout": json.dumps(value), **overrides}

        with mock.patch.object(pickup.operator, "grabowski_github") as read:
            read.return_value = response(observed)
            pickup._own_pr_convergence_pr_guard(plan)
            for section, key, value in (
                (None, "state", "closed"), ("head", "sha", "f" * 40),
                ("head", "ref", "foreign"), ("head", "repo", "elsewhere/example"),
                ("base", "sha", "f" * 40), ("base", "ref", "foreign"),
                ("base", "repo", "elsewhere/example"),
            ):
                with self.subTest(section=section, key=key):
                    changed = json.loads(json.dumps(observed))
                    (changed if section is None else changed[section])[key] = value
                    read.return_value = response(changed)
                    with self.assertRaisesRegex(pickup.BureauPickupError, "own-pr-convergence-pr-drift"):
                        pickup._own_pr_convergence_pr_guard(plan)
            read.return_value = response(observed, stdout_truncated=True)
            with self.assertRaisesRegex(pickup.BureauPickupError, "pr-observation-failed"):
                pickup._own_pr_convergence_pr_guard(plan)

    def test_mcp_tool_registration_contract(self) -> None:
        tree = ast.parse(Path(pickup.__file__).read_text(encoding="utf-8"))
        expected = {
            "grabowski_bureau_pickup_execute": "MUTATING",
            "grabowski_bureau_pickup_status": "READ_ONLY",
            "grabowski_bureau_pickup_release": "MUTATING",
        }
        observed: dict[str, str] = {}
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not (
                    isinstance(decorator, ast.Call)
                    and isinstance(decorator.func, ast.Attribute)
                    and isinstance(decorator.func.value, ast.Name)
                    and decorator.func.value.id == "mcp"
                    and decorator.func.attr == "tool"
                ):
                    continue
                values = {item.arg: item.value for item in decorator.keywords}
                name = values.get("name")
                annotations = values.get("annotations")
                if (
                    isinstance(name, ast.Constant)
                    and isinstance(name.value, str)
                    and isinstance(annotations, ast.Name)
                ):
                    observed[name.value] = annotations.id
        self.assertEqual(expected, observed)

    def test_server_bureau_run_delegation_uses_complete_live_owner_lease_set(self) -> None:
        run_id = "BUR-RUN-20260914T120000Z-aaaaaaaaaa"
        owner = f"bureau-run:{run_id}"
        resource_evidence = {
            "schema_version": 1,
            "kind": "grabowski_live_bureau_run_lease_delegation_evidence",
            "run_id": run_id,
            "lease_owner_id": owner,
            "resource_keys": ["component:expanded", "path:/repo/original.py"],
            "resource_keys_sha256": "a" * 64,
            "lease_snapshots": [{"resource_key": "expanded"}],
            "lease_bindings_sha256": "b" * 64,
            "minimum_expires_at_unix": 200,
            "observed_at_unix": 100,
        }
        status = {
            "run_id": run_id,
            "coordination_sha256": "c" * 64,
            "coordination": {
                "status": "coordinated",
                "run": {
                    "run_id": run_id,
                    "task_id": "TASK-1",
                    "worker_id": "worker-1",
                },
                "lease": {"status": "active-bound"},
            },
            "execution_binding": {"actively_bound": True},
        }
        with (
            mock.patch.object(
                pickup, "grabowski_bureau_pickup_status", return_value=status
            ),
            mock.patch.object(
                pickup.resources,
                "bureau_run_lease_delegation_evidence",
                return_value=resource_evidence,
            ) as evidence_read,
        ):
            evidence = pickup.server_bureau_run_lease_delegation_evidence(run_id)

        evidence_read.assert_called_once_with(owner)
        self.assertEqual(resource_evidence["resource_keys"], evidence["resource_keys"])
        self.assertEqual("TASK-1", evidence["task_id"])
        self.assertEqual("worker-1", evidence["worker_id"])
        self.assertEqual("c" * 64, evidence["coordination_sha256"])

    def test_execute_request_type_contract_is_complete_and_strict(self) -> None:
        required = {"worker_id", "capabilities"}
        optional = {
            "task_id",
            "resource",
            "kind",
            "base_dir",
            "approval_source",
            "approval_level",
            "lease_ttl_seconds",
            "create_workspace",
            "repository_scope_manifests",
            "nonconflict_proofs",
            "registry_root",
            "expected_claim",
        }
        self.assertEqual(required, set(pickup.BureauPickupRequest.__required_keys__))
        self.assertEqual(optional, set(pickup.BureauPickupRequest.__optional_keys__))
        self.assertEqual(
            {"extra": "forbid", "strict": True},
            pickup.BureauPickupRequest.__pydantic_config__,
        )

    def test_execute_registered_request_schema_is_complete_and_strict(self) -> None:
        if not hasattr(pickup.mcp, "list_tools"):
            self.skipTest("real FastMCP unavailable in dependency-free validation")
        tool = next(
            item
            for item in asyncio.run(pickup.mcp.list_tools())
            if item.name == "grabowski_bureau_pickup_execute"
        )
        schema = tool.inputSchema
        self.assertEqual({"request"}, set(schema["properties"]))
        self.assertEqual(["request"], schema["required"])

        request_schema = schema
        for component in (
            schema["properties"]["request"]["$ref"].removeprefix("#/").split("/")
        ):
            request_schema = request_schema[component]

        required = {"worker_id", "capabilities"}
        optional = {
            "task_id",
            "resource",
            "kind",
            "base_dir",
            "approval_source",
            "approval_level",
            "lease_ttl_seconds",
            "create_workspace",
            "repository_scope_manifests",
            "nonconflict_proofs",
            "registry_root",
            "expected_claim",
        }
        self.assertEqual("object", request_schema["type"])
        self.assertEqual(required | optional, set(request_schema["properties"]))
        self.assertEqual(required, set(request_schema["required"]))
        self.assertTrue(optional.isdisjoint(request_schema["required"]))
        self.assertFalse(request_schema["additionalProperties"])
        self.assertEqual(
            ["operator", "break_glass"],
            request_schema["properties"]["approval_level"]["enum"],
        )

    def test_error_message_preserves_structured_details_at_mcp_boundary(
        self,
    ) -> None:
        details = {
            "status": "failed",
            "source_code": "state-error",
            "detail": "unknown coordinated claim task TEST-T001",
        }
        message = pickup._bureau_pickup_error_message(
            "claim-intent-state-error", details, None
        )

        prefix, payload = message.split(
            f"\n{pickup.MCP_ERROR_ENVELOPE_MARKER}", 1
        )

        self.assertEqual("claim-intent-state-error", prefix)
        self.assertEqual(
            {
                "schema_version": 1,
                "kind": "grabowski_bureau_pickup_error",
                "code": "claim-intent-state-error",
                "details": {
                    "status": "failed",
                    "source_code": "state-error",
                    "detail": "unknown coordinated claim task TEST-T001",
                },
            },
            json.loads(payload),
        )

    def test_fastmcp_error_keeps_structured_pickup_evidence(self) -> None:
        if not hasattr(pickup.mcp, "_tool_manager"):
            self.skipTest("real FastMCP unavailable in dependency-free validation")
        from mcp.server.fastmcp.exceptions import ToolError

        error = pickup.BureauPickupError(
            "claim-intent-state-error",
            details={
                "status": "failed",
                "source_code": "state-error",
                "detail": "unknown coordinated claim task TEST-T001",
            },
        )
        with mock.patch.object(pickup, "_prepare_request", side_effect=error):
            with self.assertRaises(ToolError) as raised:
                asyncio.run(
                    pickup.mcp._tool_manager.call_tool(
                        "grabowski_bureau_pickup_execute",
                        {
                            "request": {
                                "worker_id": "operator-test",
                                "capabilities": ["repository", "shell"],
                                "task_id": "TEST-T001",
                            }
                        },
                    )
                )

        message = str(raised.exception)
        self.assertIn(pickup.MCP_ERROR_ENVELOPE_MARKER, message)
        self.assertIn('"source_code":"state-error"', message)
        self.assertIn('"status":"failed"', message)

    def test_minimal_valid_request_normalizes_without_changing_runtime_defaults(
        self,
    ) -> None:
        normalized = pickup._normalize_request(
            {
                "worker_id": "operator-test",
                "capabilities": ["shell", "repository"],
                "task_id": "TEST-T001",
            }
        )
        self.assertEqual("operator-test", normalized["worker_id"])
        self.assertEqual(["repository", "shell"], normalized["capabilities"])
        self.assertEqual("TEST-T001", normalized["task_id"])
        self.assertEqual("interactive-agent", normalized["kind"])
        self.assertEqual(900, normalized["lease_ttl_seconds"])
        self.assertTrue(normalized["create_workspace"])
        self.assertEqual(
            str(pickup.COORDINATION_ROOT),
            normalized["coordination_root"],
        )

    def test_minimal_request_without_task_id_selects_next_task_implicitly(self) -> None:
        normalized = pickup._normalize_request(
            {
                "worker_id": "operator-test",
                "capabilities": ["repository", "shell"],
            }
        )
        self.assertIsNone(normalized["task_id"])

        intent = self.intent()
        with mock.patch.object(
            pickup.bureau, "_invoke_bureau", return_value={"status": "claim-intent", "intent": intent},
        ) as invoke:
            payload = pickup._claim_intent(normalized)

        arguments = invoke.call_args.args[0]
        self.assertNotIn("--task-id", arguments)
        validated, existing = pickup._validate_intent_result(payload, normalized)
        self.assertFalse(existing)
        self.assertEqual(intent["task_id"], validated["task_id"])
        self.assertIsNone(normalized["task_id"])

    def test_scope_resume_deadline_does_not_change_effect_or_readback(self) -> None:
        request = pickup._normalize_request(
            {"worker_id": "operator-test", "capabilities": ["repository", "shell"]}
        )
        intent = self.intent()
        for operation, options, timeout, mutation in (
            ("orphan-resume", ["--scope-amendment-preview"], 90, False),
            ("orphan-resume", ["--scope-amendment-apply", "a" * 64], 90, True),
            ("orphan-resume", None, 30, True),
            ("active-scope-preview", ["--scope-amendment-preview"], 30, False),
            ("active-scope-apply", ["--scope-amendment-apply", "a" * 64], 30, True),
        ):
            with self.subTest(operation=operation, options=options), mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value={}
            ) as invoke:
                pickup._resume_orphaned_run(
                    request, intent, {"updated_at": "2026-12-17T00:00:00Z"}, "b" * 64,
                    revision_proof=intent, operation=operation, scope_options=options,
                )
                invoke.assert_called_once()
                self.assertEqual(timeout, invoke.call_args.kwargs["timeout_seconds"])
                self.assertIs(mutation, invoke.call_args.kwargs["mutation"])
                self.assertEqual(
                    [f"bureau_run:{intent['run_id']}", f"grabowski_leases:{intent['lease_owner_id']}"],
                    invoke.call_args.kwargs["required_readback"],
                )

    def test_claim_phases_have_bounded_deadline_separate_from_readback(self) -> None:
        request = pickup._normalize_request(
            {"worker_id": "operator-test", "capabilities": ["repository", "shell"]}
        )
        intent = self.intent()
        run_dir = self.root / "run"
        run_dir.mkdir()
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau", return_value={}) as invoke,
            mock.patch.object(pickup, "_lease_binding", return_value=run_dir / "lease.json"),
        ):
            pickup._claim_intent(request)
            self.assertEqual(90, invoke.call_args.kwargs["timeout_seconds"])
            self.assertTrue(invoke.call_args.kwargs["include_runtime_identity"])
            self.assertFalse(invoke.call_args.kwargs.get("mutation", False))
            pickup._commit_claim(intent, request, run_dir)
            self.assertEqual(90, invoke.call_args.kwargs["timeout_seconds"])
            self.assertTrue(invoke.call_args.kwargs["mutation"])
            self.assertEqual(
                [f"bureau_run:{intent['run_id']}", f"grabowski_leases:{intent['lease_owner_id']}"],
                invoke.call_args.kwargs["required_readback"],
            )
            pickup._coordination_status(
                intent["run_id"], registry_root=request["registry_root"],
                coordination_root=request["coordination_root"],
            )
            self.assertNotIn("timeout_seconds", invoke.call_args.kwargs)
        self.assertEqual(30, pickup.bureau.COMMAND_TIMEOUT_SECONDS)

    def test_explicit_task_id_stays_strict_on_bureau_selection(self) -> None:
        normalized = pickup._normalize_request(
            {
                "worker_id": "operator-test",
                "capabilities": ["repository", "shell"],
                "task_id": "TEST-T999",
            }
        )
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "claim-intent-task-mismatch"
        ):
            pickup._validate_intent_result(
                {"status": "claim-intent", "intent": self.intent()}, normalized
            )

    def test_normalizer_still_rejects_unknown_request_fields(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported request fields"):
            pickup._normalize_request(
                {
                    "worker_id": "operator-test",
                    "capabilities": ["repository"],
                    "task_id": "TEST-T001",
                    "goal": "guessing must fail closed",
                }
            )

    def test_private_root_rejects_symlink(self) -> None:
        target = self.root / "redirected-root"
        target.mkdir(mode=0o700)
        pickup.STATE_ROOT.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "pickup-root-directory-open-failed"
        ):
            pickup._private_root()

    def test_run_directory_rejects_symlinked_runs_directory(self) -> None:
        pickup._private_root()
        target = self.root / "redirected-runs"
        target.mkdir(mode=0o700)
        (pickup.STATE_ROOT / "runs").symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "pickup-runs-directory-open-failed"
        ):
            pickup._run_directory(self.intent()["run_id"])

    def test_run_directory_rejects_symlinked_run_directory(self) -> None:
        pickup._private_root()
        runs = pickup.STATE_ROOT / "runs"
        runs.mkdir(mode=0o700)
        target = self.root / "redirected-run"
        target.mkdir(mode=0o700)
        (runs / self.intent()["run_id"]).symlink_to(
            target, target_is_directory=True
        )
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "pickup-run-directory-open-failed"
        ):
            pickup._run_directory(self.intent()["run_id"])

    def test_private_root_rejects_nonprivate_mode(self) -> None:
        pickup.STATE_ROOT.mkdir(mode=0o700)
        pickup.STATE_ROOT.chmod(0o755)
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "pickup-root-directory-unsafe"
        ):
            pickup._private_root()

    def test_private_root_rejects_foreign_owner_identity(self) -> None:
        pickup.STATE_ROOT.mkdir(mode=0o700)
        with mock.patch.object(pickup.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "pickup-root-directory-unsafe"
            ):
                pickup._private_root()

    def test_existing_directory_chain_ignores_parent_metadata_churn(self) -> None:
        real_fstat = pickup.os.fstat
        churned = False
        marker = self.root.parent / (
            f".pickup-parent-churn-{os.getpid()}-{time.time_ns()}"
        )

        def fstat_after_parent_churn(descriptor: int):
            nonlocal churned
            if not churned:
                descriptor_path = Path(f"/proc/self/fd/{descriptor}").resolve()
                if descriptor_path == self.root.parent:
                    marker.mkdir(mode=0o700)
                    churned = True
            return real_fstat(descriptor)

        descriptor = None
        try:
            with mock.patch.object(
                pickup.os, "fstat", side_effect=fstat_after_parent_churn
            ):
                descriptor = pickup._open_existing_directory_chain(
                    self.root, label="test-parent"
                )
            self.assertTrue(churned)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if marker.exists():
                marker.rmdir()

    def test_file_snapshot_identity_keeps_mutable_metadata(self) -> None:
        path = self.root / "snapshot-identity.txt"
        path.write_text("a", encoding="utf-8")
        before = path.stat()
        path.write_text("a longer value", encoding="utf-8")
        after = path.stat()

        self.assertEqual(
            pickup._directory_identity(before),
            pickup._directory_identity(after),
        )
        self.assertNotEqual(
            pickup._file_snapshot_identity(before),
            pickup._file_snapshot_identity(after),
        )

    def test_coordination_root_rejects_public_override(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported request fields"):
            pickup._normalize_request(
                self.request(coordination_root=str(self.root / "other-state"))
            )

    def test_coordination_root_rejects_registry_overlap(self) -> None:
        with mock.patch.object(pickup, "COORDINATION_ROOT", self.registry_root):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "coordination-root-overlaps-registry"
            ):
                pickup._normalize_request(self.request())

    def test_coordination_root_rejects_symlink(self) -> None:
        pickup._private_root()
        target = self.root / "redirected-coordination"
        target.mkdir(mode=0o700)
        pickup.COORDINATION_ROOT.symlink_to(
            target, target_is_directory=True
        )
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "pickup-coordination-open-failed"
        ):
            pickup._normalize_request(self.request())

    def test_coordination_root_rejects_nonprivate_mode(self) -> None:
        pickup._private_root()
        coordination = pickup.COORDINATION_ROOT
        coordination.mkdir(mode=0o700)
        coordination.chmod(0o755)
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "pickup-coordination-directory-unsafe"
        ):
            pickup._normalize_request(self.request())

    def test_coordination_root_is_created_private_and_stable(self) -> None:
        normalized = pickup._normalize_request(self.request())
        path = Path(pickup._ensure_coordination_root(normalized["coordination_root"]))
        self.assertEqual(pickup.COORDINATION_ROOT, path)
        self.assertEqual(0o700, path.stat().st_mode & 0o777)
        self.assertEqual(
            normalized["coordination_root"],
            pickup._ensure_coordination_root(normalized["coordination_root"]),
        )

    def test_concurrent_identical_artifact_winner_is_idempotent(self) -> None:
        run_dir = pickup._run_directory(self.intent()["run_id"])
        target = run_dir / "race.json"
        payload = {"ok": True}
        encoded = pickup._canonical_json(payload)
        real_open = os.open
        injected = False

        def publish_winner(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal injected
            if (
                path == target.name
                and flags & os.O_EXCL
                and dir_fd is not None
                and not injected
            ):
                injected = True
                winner = real_open(path, flags, mode, dir_fd=dir_fd)
                try:
                    os.write(winner, encoded)
                    os.fsync(winner)
                finally:
                    os.close(winner)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        with mock.patch.object(pickup.os, "open", side_effect=publish_winner):
            digest = pickup._write_bound_json(target, payload)
        self.assertTrue(injected)
        self.assertEqual(digest, pickup.hashlib.sha256(encoded).hexdigest())
        self.assertEqual(target.read_bytes(), encoded)

    def test_artifact_publish_rejects_run_directory_path_swap(self) -> None:
        run_dir = pickup._run_directory(self.intent()["run_id"])
        real_assert = pickup._assert_private_directory_binding
        run_checks = 0

        def swap_on_publish(descriptor, path, *, label):
            nonlocal run_checks
            if label == "pickup-run":
                run_checks += 1
                if run_checks == 3:
                    displaced = path.with_name(path.name + "-displaced")
                    path.rename(displaced)
                    path.mkdir(mode=0o700)
            return real_assert(descriptor, path, label=label)

        with mock.patch.object(
            pickup,
            "_assert_private_directory_binding",
            side_effect=swap_on_publish,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "pickup-run-directory-unsafe"
            ):
                pickup._write_bound_json(run_dir / "artifact.json", {"ok": True})
        self.assertFalse((run_dir / "artifact.json").exists())
        self.assertFalse(
            (run_dir.with_name(run_dir.name + "-displaced") / "artifact.json").exists()
        )

    def request(self, **overrides):
        value = {
            "worker_id": "operator-test",
            "capabilities": ["repository", "shell"],
            "task_id": "TEST-T001",
            "base_dir": str(self.root / "worktrees"),
            "lease_ttl_seconds": 300,
            "create_workspace": True,
        }
        value.update(overrides)
        return value

    def current_registry_revision_proof(
        self, binding, intent, *, coordination_root=None, successor_dir=None
    ):
        if binding["identity"].get("kind") == "explicit-registry-root":
            return {
                "task_id": intent["task_id"],
                "initiative_id": "TEST-I001",
                "task_sha256": intent["task_sha256"],
                "plan_sha256": intent["plan_sha256"],
                "task_state": "ready",
                "task_authority": {"kind": "test-current-task-spec"},
            }
        return REAL_CURRENT_REGISTRY_REVISION_PROOF(
            binding,
            intent,
            coordination_root=coordination_root,
            successor_dir=successor_dir,
        )

    def bound_activity_status(
        self,
        intent,
        journal_identity,
        external,
        activity_id,
        *,
        status="recorded",
    ):
        bound_activity = None
        if status == "recorded":
            if external["external_unbound"]:
                evidence = {
                    "source": "exact-run-binding",
                    "binding_status": "explicitly-unbound",
                }
            else:
                observed_at = "2026-07-24T12:59:59Z"
                if observed_at == external["external_observed_at"]:
                    observed_at = "2026-07-24T13:00:00Z"
                evidence = {
                    "source": "adapter.observe",
                    "external_system": external["external_system"],
                    "external_id": external["external_id"],
                    "observed_state": (
                        external["external_state"]
                        if external["external_state"] in {"running", "succeeded"}
                        else "running"
                    ),
                    "observed_at": observed_at,
                }
            bound_activity = {
                "kind": "bureau.bound_activity_heartbeat",
                "source": "bound-activity",
                "outcome": "succeeded",
                "activity": pickup._bound_activity_binding(
                    intent, journal_identity, external, activity_id
                ),
                "evidence": evidence,
                "heartbeat_at": self.utc_heartbeat(),
            }
        return {
            "schema_version": 1,
            "kind": "bureau_bound_activity_status",
            "status": status,
            "run_id": intent["run_id"],
            "activity_id": activity_id,
            "bound_activity": bound_activity,
        }

    def lease_repair_heartbeat_readback(
        self,
        intent,
        request,
        acquisition,
        registry_binding,
        journal_identity,
        external,
        receipt,
    ):
        del request, acquisition, registry_binding
        state = "verifying" if external["external_state"] == "succeeded" else "assigned"
        external_snapshot = None
        if not external["external_unbound"]:
            external_snapshot = {
                field: external[field]
                for field in (
                    "external_system",
                    "external_id",
                    "external_state",
                    "external_observed_at",
                )
            }
        readback = self.coordinated_status(
            intent,
            state=state,
            include_heartbeat=True,
            external=external_snapshot,
        )
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        readback["bound_activity"] = self.bound_activity_status(
            intent, journal_identity, external, activity_id
        )
        return readback

    def intent(self, keys=None):
        run_id = "BUR-RUN-20260724T120000Z-0123456789"
        return {
            "schema_version": 1,
            "run_id": run_id,
            "task_id": "TEST-T001",
            "worker_id": "operator-test",
            "kind": "interactive-agent",
            "capabilities": ["repository", "shell"],
            "resource": None,
            "task_sha256": "1" * 64,
            "plan_sha256": "2" * 64,
            "required_resource_keys": sorted(keys or ["path:/tmp/pickup-test"]),
            "lease_owner_id": f"bureau-run:{run_id}",
            "created_at": "2026-07-24T12:00:00Z",
            "expires_at_unix": int(time.time()) + 300,
            "workspace": None,
            "operator_approval": {"approved": True},
            "runtime_truth_sha256": "3" * 64,
            "does_not_establish": [],
            "intent_sha256": "4" * 64,
        }

    def write_machine_complete_task(
        self,
        *,
        state="ready",
        acceptance_results=None,
        include_bound_evidence=True,
    ):
        verified_at = "2026-08-02T19:35:34Z"
        completion = {
            "state": "verified",
            "verified_at": verified_at,
            "acceptance_results": acceptance_results or {"contract": True},
        }
        verification = {
            "authority": "test-machine-evidence",
            "task_sha256": "1" * 64,
            "plan_sha256": "2" * 64,
        }
        if include_bound_evidence:
            completion.update(
                {
                    "runtime_head": "3" * 40,
                    "connector_snapshot_receipt_sha256": "4" * 64,
                }
            )
            verification.update(
                {
                    "runtime_head": "3" * 40,
                    "connector_snapshot_receipt_sha256": "4" * 64,
                }
            )
        task = {
            "schema_version": 1,
            "id": "TEST-T001",
            "state": state,
            "acceptance": [{"id": "contract", "assertion": "done"}],
            "metadata": {
                "verified_at": verified_at,
                "partial_completion": {"completion": completion},
                "verification": verification,
            },
        }
        path = self.registry_root / "registry" / "tasks" / "TEST-T001.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(task), encoding="utf-8")
        return path

    @staticmethod
    def lease(key, owner, metadata="a" * 64):
        return {
            "resource_key": key,
            "owner_id": owner,
            "purpose": "test",
            "acquired_at_unix": 1,
            "updated_at_unix": 1,
            "expires_at_unix": int(time.time()) + 300,
            "metadata_sha256": metadata,
            "reclaimed_from_owner": None,
        }

    @staticmethod
    def expired_persisted_lease(lease, **overrides):
        now = int(time.time())
        value = {
            **pickup._lease_snapshot(lease),
            "purpose": lease["purpose"],
            "acquired_at_unix": 1,
            "updated_at_unix": 1,
            "expires_at_unix": now - 1,
        }
        value.update(overrides)
        return value

    def valid_nonconflict_group(
        self,
        intent,
        *,
        proof_ttl_seconds=300,
        lease_ttl_seconds=120,
    ):
        resource_key = intent["required_resource_keys"][0]
        self.assertTrue(resource_key.startswith("path:"))
        path = Path(resource_key.removeprefix("path:"))
        repository = path.parent
        requested_scope = {
            "schema_version": 1,
            "repository": str(repository),
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-branch",
            "worktree": str(repository),
            "effects": ["write"],
            "paths": [str(path)],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        existing_scope = {
            **requested_scope,
            "task_id": "TEST-T002",
            "head": "b" * 40,
            "branch": "existing-branch",
            "worktree": str(repository.parent / "existing-worktree"),
            "paths": [str(repository / "existing.py")],
        }
        now = int(time.time())
        proof = pickup.nonconflict.create_nonconflict_proof(
            blocked_lease={
                "resource_key": f"repo:{repository}",
                "owner_id": "other-owner",
                "acquired_at_unix": now - 1,
                "updated_at_unix": now - 1,
                "expires_at_unix": now + 3600,
                "metadata_sha256": "a" * 64,
            },
            existing_scope=existing_scope,
            requesting_owner=intent["lease_owner_id"],
            resource_keys=[resource_key],
            purpose=f"Bureau coordinated pickup {intent['run_id']} group other",
            requested_scope=requested_scope,
            requested_scope_complete=True,
            proof_ttl_seconds=proof_ttl_seconds,
            now=now,
        )
        return {
            "name": "other",
            "resource_keys": [resource_key],
            "metadata": {
                "scope_manifest": requested_scope,
                "scope_manifest_complete": True,
            },
            "nonconflict_proof": proof,
            "ttl_seconds": lease_ttl_seconds,
        }

    @staticmethod
    def utc_heartbeat(age_seconds: int = 30) -> str:
        moment = datetime.now(timezone.utc) - timedelta(seconds=age_seconds)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def coordinated_status(
        intent,
        state="assigned",
        blocking=False,
        *,
        heartbeat_at=None,
        include_heartbeat=False,
        external=None,
    ):
        keys = intent["required_resource_keys"]
        run = {
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "state": state,
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
        }
        envelope = {
            "schema_version": 1,
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "claim_intent": intent,
        }
        run["envelope_sha256"] = pickup._sha256(envelope)
        if include_heartbeat or heartbeat_at is not None:
            run["heartbeat_at"] = (
                heartbeat_at
                if heartbeat_at is not None
                else BureauPickupTests.utc_heartbeat()
            )
        if external:
            run.update(external)
            if any(
                run.get(field) is not None
                for field in ("external_system", "external_id", "external_state")
            ):
                run.setdefault(
                    "external_observed_at", BureauPickupTests.utc_heartbeat()
                )
        return {
            "status": "coordinated",
            "run": run,
            "claim_intent_sha256": intent["intent_sha256"],
            "release": {
                "required": bool(keys),
                "owner_id": intent["lease_owner_id"],
                "resource_keys": keys,
                "claim_intent_sha256": intent["intent_sha256"],
            },
            "blocking": blocking,
        }

    def bound_coordinated_status(
        self, intent, state="assigned", blocking=False, **kwargs
    ):
        return self.coordinated_status(
            intent,
            state=state,
            blocking=blocking,
            include_heartbeat=True,
            **kwargs,
        )

    def test_execute_claims_after_exact_lease_acquisition(self) -> None:
        intent = self.intent()
        lease = self.lease(
            intent["required_resource_keys"][0], intent["lease_owner_id"]
        )
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    self.coordinated_status(intent),
                ],
            ) as invoke,
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ) as acquire,
        ):
            result = pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(result["status"], "claimed")
        self.assertEqual(result["run_id"], intent["run_id"])
        self.assertEqual(acquire.call_count, 1)
        metadata = acquire.call_args.kwargs["metadata"]
        self.assertEqual(metadata["task_id"], intent["task_id"])
        self.assertEqual(metadata["run_id"], intent["run_id"])
        self.assertEqual(metadata["claim_intent_sha256"], intent["intent_sha256"])
        intent_argv = invoke.call_args_list[0].args[0]
        self.assertTrue(invoke.call_args_list[0].kwargs["include_runtime_identity"])
        commit_argv = invoke.call_args_list[1].args[0]
        readback_argv = invoke.call_args_list[2].args[0]
        expected_coordination = str(pickup.COORDINATION_ROOT)
        for argv in (intent_argv, commit_argv, readback_argv):
            root_index = argv.index("--root")
            self.assertEqual(argv[root_index + 1], str(self.registry_root))
            state_index = argv.index("--state-root")
            self.assertEqual(argv[state_index + 1], expected_coordination)
        self.assertIn("--workspace", commit_argv)
        self.assertEqual(0o700, Path(expected_coordination).stat().st_mode & 0o777)
        run_dir = Path(result["journal"])
        self.assertTrue((run_dir / "intent.json").is_file())
        self.assertEqual(
            self.default_registry_binding["identity"],
            json.loads(
                (run_dir / "registry-binding.json").read_text(encoding="utf-8")
            ),
        )
        self.assertEqual(
            self.default_registry_binding["identity"]["binding_sha256"],
            result["registry_binding_sha256"],
        )
        self.assertTrue((run_dir / "acquisition.json").is_file())
        self.assertTrue((run_dir / "commit-result.json").is_file())
        self.assertTrue((run_dir / "commit-readback.json").is_file())
        self.assertEqual(
            pickup._sha256(self.coordinated_status(intent)),
            result["run_readback_sha256"],
        )
        stored_request = json.loads((run_dir / "request.json").read_text(encoding="utf-8"))
        self.assertEqual(expected_coordination, stored_request["coordination_root"])
        self.assertEqual(
            self.default_registry_binding["identity"]["binding_sha256"],
            stored_request["registry_binding_sha256"],
        )
        self.assertEqual((run_dir / "intent.json").stat().st_mode & 0o777, 0o600)

    def test_t017_host_path_service_claim_is_contract_bound(self) -> None:
        keys = [
            "host:heim-pc",
            "path:/tmp/t141-exact-target",
            "service:bureau-halfhour-operator.service",
        ]
        intent = self.intent(keys)
        leases = [
            self.lease(key, intent["lease_owner_id"])
            for key in intent["required_resource_keys"]
        ]
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    self.coordinated_status(intent),
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={
                    "leases": leases,
                    "owner_id": intent["lease_owner_id"],
                },
            ) as acquire,
        ):
            result = pickup.grabowski_bureau_pickup_execute(self.request())

        self.assertEqual("claimed", result["status"])
        self.assertEqual(intent["required_resource_keys"], result["resource_keys"])
        acquire.assert_called_once()
        self.assertEqual(
            intent["required_resource_keys"],
            acquire.call_args.args[1],
        )
        metadata = acquire.call_args.kwargs["metadata"]
        self.assertEqual("other", metadata["pickup_group"])
        self.assertEqual(
            pickup.resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION,
            metadata["resource_lease_contract_version"],
        )
        acquisition = json.loads(
            (Path(result["journal"]) / "acquisition.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            pickup.resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION,
            acquisition["resource_lease_contract_version"],
        )
        self.assertEqual(intent["required_resource_keys"], acquisition["resource_keys"])
        self.assertIn("host:heim-pc", acquisition["resource_keys"])

    def test_unknown_claim_intent_resource_kind_fails_before_effect(self) -> None:
        intent = self.intent(
            ["path:/tmp/t141-never-leased", "unknown-kind:heim-pc"]
        )
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "claim-intent-resource-key-invalid",
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())

        invoke.assert_called_once()
        acquire.assert_not_called()
        self.assertFalse(
            (pickup.STATE_ROOT / "runs" / intent["run_id"]).exists()
        )
        self.assertFalse(raised.exception.details["effect_started"])
        self.assertEqual(
            ["claim-intent"], raised.exception.details["required_readback"]
        )
        self.assertEqual(1, raised.exception.details["resource_key_index"])
        self.assertEqual("ValueError", raised.exception.details["error_type"])
        self.assertRegex(
            raised.exception.details["resource_key_sha256"], r"^[0-9a-f]{64}$"
        )

    def test_noncanonical_claim_intent_resource_key_fails_before_effect(self) -> None:
        intent = self.intent(["path:/tmp/t141/../t141-target"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "claim-intent-resource-key-noncanonical",
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())

        invoke.assert_called_once()
        acquire.assert_not_called()
        self.assertFalse(raised.exception.details["effect_started"])
        self.assertRegex(
            raised.exception.details["normalized_resource_key_sha256"],
            r"^[0-9a-f]{64}$",
        )

    def test_empty_claim_intent_resource_set_remains_compatible(self) -> None:
        intent = self.intent()
        intent["required_resource_keys"] = []
        payload = {"status": "claim-intent", "intent": intent}
        request = pickup._normalize_request(self.request())
        observed, existing = pickup._validate_intent_result(payload, request)
        self.assertFalse(existing)
        self.assertEqual([], observed["required_resource_keys"])

    def test_acquisition_rejects_unknown_resource_lease_contract_version(self) -> None:
        intent = self.intent()
        acquisition = {
            "schema_version": pickup.SCHEMA_VERSION,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_lease_contract_version": "999",
            "resource_keys": intent["required_resource_keys"],
            "leases": [],
            "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        with self.assertRaisesRegex(
            pickup.BureauPickupError,
            "acquisition-resource-lease-contract-unsupported",
        ):
            pickup._validate_acquisition(acquisition)

    def test_legacy_acquisition_without_contract_version_remains_readable(self) -> None:
        intent = self.intent([])
        acquisition = {
            "schema_version": pickup.SCHEMA_VERSION,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": [],
            "leases": [],
            "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        pickup._validate_acquisition(acquisition)

    def test_canonical_registry_scan_hashes_more_than_16mib(self) -> None:
        # Current signed Bureau inventory exceeds the old 16 MiB ceiling.
        # Keep hashing every complete file instead of trusting a size-only
        # shortcut or skipping the source identity check.
        chunk = b"r" * (5 * 1024 * 1024)
        paths = [f"registry/tasks/large-{n}.json" for n in range(4)]
        with mock.patch.object(
            pickup.bureau,
            "_read_regular_file_snapshot",
            return_value=mock.Mock(raw=chunk),
        ) as read:
            observed = pickup._observed_registry_tree_sha256(
                self.registry_root, paths
            )
        expected = hashlib.sha256()
        for item in paths:
            encoded = Path(item).as_posix().encode("utf-8")
            expected.update(len(encoded).to_bytes(4, "big"))
            expected.update(encoded)
            expected.update(len(chunk).to_bytes(8, "big"))
            expected.update(chunk)
        self.assertEqual(expected.hexdigest(), observed)
        self.assertEqual(read.call_count, 4)

    def test_canonical_registry_scan_still_rejects_above_32mib(self) -> None:
        chunk = b"r" * (5 * 1024 * 1024)
        paths = [f"registry/tasks/too-large-{n}.json" for n in range(7)]
        self.assertEqual(pickup.MAX_REGISTRY_TREE_BYTES, 32 * 1024 * 1024)
        with mock.patch.object(
            pickup.bureau,
            "_read_regular_file_snapshot",
            return_value=mock.Mock(raw=chunk),
        ) as read:
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "canonical-registry-tree-too-large"
            ):
                pickup._observed_registry_tree_sha256(self.registry_root, paths)
        self.assertEqual(read.call_count, 7)

    def managed_registry_fixture(self):
        source_commit = "a" * 40
        relative = "registry/queue.json"
        tracked = self.registry_root / relative
        tracked.parent.mkdir()
        tracked.write_text('{"queue":[]}\n', encoding="utf-8")
        paths = [relative]
        tree_sha256 = pickup._observed_registry_tree_sha256(
            self.registry_root, paths
        )
        inventory_path = self.registry_root / ".bureau-runtime-snapshot.json"
        inventory_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "kind": "bureau_registry_snapshot",
                    "source_commit": source_commit,
                    "tree_sha256": tree_sha256,
                    "paths": paths,
                }
            ),
            encoding="utf-8",
        )
        inventory = pickup.bureau._read_regular_file_snapshot(
            inventory_path, label="test-inventory"
        )
        managed = mock.Mock()
        managed.registry_root = self.registry_root
        managed.source_commit = source_commit
        managed.registry_tree_sha256 = tree_sha256
        managed.launcher.sha256 = "c" * 64
        managed.manifest.sha256 = "d" * 64
        managed.inventory = inventory
        return managed, tracked

    def canonical_registry_binding_fixture(self):
        managed, tracked = self.managed_registry_fixture()
        with (
            mock.patch.object(
                pickup.bureau, "_managed_runtime_binding", return_value=managed
            ),
            mock.patch.object(pickup.bureau, "_assert_managed_runtime_unchanged"),
        ):
            binding = REAL_CANONICAL_REGISTRY_BINDING()
        return binding, managed, tracked

    def orphan_recovery_binding(
        self, root, source_commit, task, initiative, *, include_task=True
    ):
        root.mkdir(parents=True, exist_ok=True)
        documents = {f"registry/initiatives/{initiative['id']}.json": initiative}
        if include_task:
            documents[f"registry/tasks/{task['id']}.json"] = task
        paths = sorted(documents)
        for relative, value in documents.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(value), encoding="utf-8")
        tree_sha256 = pickup._observed_registry_tree_sha256(root, paths)
        inventory_path = root / ".bureau-runtime-snapshot.json"
        inventory_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "kind": "bureau_registry_snapshot",
                    "source_commit": source_commit,
                    "tree_sha256": tree_sha256,
                    "paths": paths,
                }
            ),
            encoding="utf-8",
        )
        inventory = pickup.bureau._read_regular_file_snapshot(
            inventory_path, label="test-orphan-recovery-inventory"
        )
        identity = {
            "schema_version": 1,
            "kind": "canonical-registry-binding",
            "registry_root": str(root),
            "source_commit": source_commit,
            "registry_tree_sha256": tree_sha256,
            "launcher_sha256": "c" * 64,
            "manifest_sha256": "d" * 64,
            "inventory_path": str(inventory_path),
            "inventory_sha256": inventory.sha256,
        }
        identity["binding_sha256"] = pickup._sha256(identity)
        return pickup._registry_binding_from_identity(identity)

    def orphan_recovery_documents(self, *, keys=None, repository=None, file_scope=False):
        task = {
            "schema_version": 1,
            "id": "TEST-T001",
            "initiative": "TEST-I001",
            "state": "ready",
            "goal": "recover the same run",
        }
        initiative = {
            "schema_version": 1,
            "id": "TEST-I001",
            "state": "active",
            "current_plan": {"repository": "test", "path": "plan.md"},
        }
        if file_scope:
            task["execution"] = {
                "working_repository": str(self.root / "repository"),
                "grabowski_resources": keys,
            }
        revision = json.loads(json.dumps(task))
        revision.pop("state", None)
        intent = self.intent(keys or ["path:/tmp/orphan-recovery-placeholder"])
        intent["required_resource_keys"] = sorted(keys or [])
        intent["task_sha256"] = pickup._sha256(revision)
        intent["plan_sha256"] = pickup._sha256(initiative["current_plan"])
        repo = repository or str(self.root / "repository")
        workspace = self.root / "workspace"
        workspace.mkdir(exist_ok=True)
        intent["workspace"] = {
            "repository": repo,
            "source_head_at_intent": "a" * 40,
            "baseline_commit": "b" * 40,
            "workspace_branch": "bureau/test-t001/0123456789",
            "workspace_path": str(workspace),
        }
        return task, initiative, intent

    def write_orphan_recovery_journal(
        self, stored_binding, intent, stored_request, *, lease_metadata="a" * 64, task=None
    ):
        run_dir = pickup._run_directory(intent["run_id"])
        pickup._write_bound_json(
            run_dir / "registry-binding.json", stored_binding["identity"]
        )
        pickup._write_bound_json(
            run_dir / "request.json",
            {
                **stored_request,
                "registry_binding_sha256": stored_binding["identity"][
                    "binding_sha256"
                ],
            },
        )
        pickup._write_bound_json(run_dir / "intent.json", intent)
        leases = []
        groups = []
        for group in pickup._acquisition_groups(intent, stored_request):
            purpose = (
                f"Bureau coordinated pickup {intent['run_id']} group {group['name']}"
            )
            group_leases = [
                {
                    **self.lease(key, intent["lease_owner_id"], lease_metadata),
                    "purpose": purpose,
                }
                for key in group["resource_keys"]
            ]
            leases.extend(group_leases)
            groups.append(
                {
                    "group": group["name"],
                    "resource_keys": list(group["resource_keys"]),
                    "result": {
                        "owner_id": intent["lease_owner_id"],
                        "leases": group_leases,
                    },
                }
            )
        acquisition = {
            "schema_version": pickup.SCHEMA_VERSION,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"],
            "resource_lease_contract_version": (
                pickup.resources.RESOURCE_LEASE_CONTRACT_CURRENT_VERSION
            ),
            "leases": leases,
            "groups": groups,
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        pickup._write_bound_json(run_dir / "acquisition.json", acquisition)
        envelope = {
            "schema_version": 1,
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "claim_intent": intent,
            **({"task": task} if task else {}),
        }
        run = {
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "attempt": 3,
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "workspace_path": intent["workspace"]["workspace_path"],
            "workspace_branch": intent["workspace"]["workspace_branch"],
        }
        pickup._write_bound_json(
            run_dir / "commit-result.json",
            {"status": "claimed", "run": run, "envelope": envelope},
        )
        return run_dir, acquisition, pickup._journal_run_identity(run_dir, intent)

    def orphan_recovery_coordination(
        self,
        intent,
        journal_identity,
        *,
        state="orphaned",
        error=pickup.ORPHAN_RESUME_ERROR,
        external=None,
    ):
        run = {
            **journal_identity,
            "state": state,
            "error": error,
            "updated_at": "2026-08-20T07:29:34.789607Z",
            "reservations": [],
            "heartbeat_at": self.utc_heartbeat(age_seconds=0),
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        if external:
            run.update(external)
        keys = intent["required_resource_keys"]
        return {
            "status": "coordinated",
            "run": run,
            "claim_intent_sha256": intent["intent_sha256"],
            "release": {
                "required": bool(keys),
                "owner_id": intent["lease_owner_id"],
                "resource_keys": keys,
                "claim_intent_sha256": intent["intent_sha256"],
            },
            "blocking": False,
        }

    def orphan_recovery_fixture(self, *, keys=None, request_task_id="TEST-T001", file_scope=False, pin=None):
        keys = keys or []
        repository = (
            keys[0].removeprefix("repo:")
            if len(keys) == 1 and keys[0].startswith("repo:")
            else None
        )
        task, initiative, intent = self.orphan_recovery_documents(
            keys=keys, repository=repository, file_scope=file_scope
        )
        old_root = self.root / "old-registry"
        current_root = self.root / "current-registry"
        stored_binding = self.orphan_recovery_binding(
            old_root, "1" * 40, task, initiative
        )
        current_binding = self.orphan_recovery_binding(
            current_root, "2" * 40, task, initiative
        )
        self.coordination_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.coordination_root.chmod(0o700)
        database = self.coordination_root / "bureau.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.executescript(
                """
                CREATE TABLE task_spec_revisions(
                    task_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    parent_revision INTEGER,
                    spec_sha256 TEXT NOT NULL,
                    spec_json TEXT NOT NULL,
                    source TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(task_id, revision)
                );
                CREATE TABLE task_specs(
                    task_id TEXT PRIMARY KEY,
                    current_revision INTEGER NOT NULL,
                    spec_sha256 TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            spec_sha256 = pickup._sha256(task)
            connection.execute(
                "INSERT INTO task_spec_revisions VALUES(?,?,?,?,?,?,?)",
                (
                    task["id"],
                    1,
                    None,
                    spec_sha256,
                    json.dumps(task, sort_keys=True, separators=(",", ":")),
                    "test",
                    "2026-08-21T00:00:00Z",
                ),
            )
            connection.execute(
                "INSERT INTO task_specs VALUES(?,?,?,?)",
                (task["id"], 1, spec_sha256, "2026-08-21T00:00:00Z"),
            )
            connection.commit()
        finally:
            connection.close()
        stored_request = pickup._normalize_request(
            {
                **self.request(task_id=request_task_id),
                **({"expected_claim": pin} if pin else {}),
                "registry_root": str(old_root),
            },
            allow_internal_bindings=True,
        )
        current_request = {**stored_request, "registry_root": str(current_root)}
        run_dir, acquisition, journal_identity = self.write_orphan_recovery_journal(
            stored_binding, intent, stored_request, task=task if file_scope else None
        )
        orphaned = self.orphan_recovery_coordination(
            intent, journal_identity, state="orphaned"
        )
        resumed = self.orphan_recovery_coordination(
            intent, journal_identity, state="assigned", error=None
        )
        return {
            "task": task,
            "initiative": initiative,
            "intent": intent,
            "stored_binding": stored_binding,
            "current_binding": current_binding,
            "stored_request": stored_request,
            "current_request": current_request,
            "run_dir": run_dir,
            "acquisition": acquisition,
            "journal_identity": journal_identity,
            "orphaned": orphaned,
            "resumed": resumed,
        }

    def test_active_scope_confirmation_is_bound_to_exact_parent(self):
        prior = {
            "intent_sha256": "a" * 64, "task_sha256": "b" * 64, "worker_id": "original",
            "required_resource_keys": ["path:/repo/a"],
            "operator_approval": {"orphan_scope_amendment": {
                "same_scope": True, "added_resource_keys": [],
            }},
        }
        link = {
            "previous_envelope_sha256": "c" * 64, "previous_intent_sha256": "a" * 64,
            "added_resource_key": "path:/repo/b", "preview_sha256": "d" * 64,
        }

        def check(**changes):
            candidate = {**prior, "task_sha256": "e" * 64,
                         "operator_approval": {"active_scope_amendment": link},
                         "required_resource_keys": ["path:/repo/a", "path:/repo/b"], **changes}
            candidate.pop("intent_sha256")
            candidate["intent_sha256"] = pickup._sha256(candidate)
            pickup._check_scope_link(prior, candidate, "c" * 64)

        check()
        with self.assertRaises(pickup.BureauPickupError):
            check(worker_id="foreign")
        with self.assertRaises(pickup.BureauPickupError):
            check(required_resource_keys=["path:/repo/a", "path:/repo/b", "path:/repo/c"])
        prior["operator_approval"]["orphan_scope_amendment"]["same_scope"] = False
        with self.assertRaises(pickup.BureauPickupError):
            check()

    def test_expired_same_scope_native_transport_and_lost_reply(self):
        self._exercise_scope_transport(["host:test", "path:/tmp/orphan-scope"], mixed=False)

    def test_expired_implicit_guard_with_original_metadata_uses_preview(self):
        self._exercise_scope_transport(
            [f"repo:{self.root / 'repository'}"], mixed=True, retained=True,
        )

    def test_orphan_scope_keeps_existing_singleton_history(self):
        key = f"repo:{self.root / 'repository'}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        row = fixture["acquisition"]["leases"][0]
        with mock.patch.object(pickup, "_persisted_resource_lease", return_value=row):
            self.assertTrue(pickup._scope_recovery_keys_supported(fixture["intent"]))
            with mock.patch.object(pickup.resources, "_now", return_value=row["expires_at_unix"] - 1):
                self.assertFalse(pickup._needs_scope_preview(fixture["intent"], fixture["acquisition"]))
            with mock.patch.object(pickup.resources, "_now", return_value=row["expires_at_unix"]):
                self.assertTrue(pickup._needs_scope_preview(fixture["intent"], fixture["acquisition"]))
            with mock.patch.dict(row, owner_id="foreign", expires_at_unix=1):
                with self.assertRaisesRegex(pickup.BureauPickupError, "lease-history-drift"):
                    pickup._needs_scope_preview(fixture["intent"], fixture["acquisition"])
        # Acquisition committed, process lost before its generation journal.
        successor = {**row, "metadata_sha256": "e" * 64, "expires_at_unix": 50}
        with mock.patch.object(pickup, "_persisted_resource_lease", return_value=successor):
            self.assertTrue(pickup._needs_scope_preview(fixture["intent"], fixture["acquisition"]))
            successor["owner_id"] = "foreign"
            with self.assertRaisesRegex(pickup.BureauPickupError, "lease-history-drift"):
                pickup._needs_scope_preview(fixture["intent"], fixture["acquisition"])

    def test_orphan_scope_preserves_single_implicit_guard(self):
        self._exercise_scope_transport([f"repo:{self.root / 'repository'}"], mixed=True)

    def test_orphan_scope_keeps_exact_repo_guard_and_paths(self):
        repo = self.root / "repository"
        keys = [f"path:{repo}/a", f"path:{repo}/b", f"repo:{repo}"]
        self._exercise_scope_transport(keys, mixed=True)

    def test_orphan_scope_rejects_foreign_or_unbounded_groups(self):
        for keys in (
            ["repo:/repo"], ["path:/repo/a", "repo:/other"],
            ["path:/repo/../elsewhere", "repo:/repo"],
            ["path:/repo/a", "repo:/repo", "repo:/second"],
            ["path:/repo/a", "repo:/repo:branch:other"],
        ):
            self.assertFalse(pickup._scope_recovery_keys_supported({
                "required_resource_keys": keys, "workspace": {"repository": "/repo"},
            }))

    def test_orphan_scope_partial_acquisition_compensates_exact_generation(self):
        owner, run = "bureau-run:test", {"run_id": "test"}
        root = self.root / "repository"
        keys = [f"path:{root}/file", f"repo:{root}"]
        successor = {"required_resource_keys": keys, "lease_owner_id": owner}
        groups = [{"name": name, "resource_keys": [key], "metadata": {},
                   "ttl_seconds": 60, "nonconflict_proof": None}
                  for name, key in [(keys[1], keys[1]), ("other", keys[0])]]
        directory = self.orphan_recovery_fixture(keys=keys)["run_dir"]
        first = self.lease(keys[1], owner)
        for drift in (False, True):
            live = {}

            def acquire(who, subset, **kwargs):
                kwargs["_commit_precondition"]()
                if subset == keys[:1]:
                    raise RuntimeError("foreign path reservation")
                live[keys[1]] = {**first, "updated_at_unix": 2} if drift else first
                return {"owner_id": who, "leases": [first]}

            with (
                mock.patch.object(pickup.resources, "inspect_resources", return_value=live),
                mock.patch.object(pickup.resources, "acquire_resources", side_effect=acquire),
                mock.patch.object(pickup.resources, "release_resources") as release,
                self.assertRaisesRegex(pickup.BureauPickupError if drift else RuntimeError,
                                       "precondition-drift" if drift else "foreign path"),
            ):
                pickup._acquire_scope_generation(
                    successor, groups, lambda: run, run, directory, "a" * 64, {},
                )
            release.assert_called_once_with(owner, keys[1:],
                                            expected_leases=[pickup._lease_snapshot(first)])

    def test_orphan_scope_interrupted_group_requires_exact_recorded_guard(self):
        owner, run = "bureau-run:test", {"run_id": "test"}
        root = self.root / "repository"
        path, repo = f"path:{root}/file", f"repo:{root}"
        successor = {**run, "required_resource_keys": [path, repo], "lease_owner_id": owner,
                     "intent_sha256": "c" * 64, "task_id": "task"}
        groups = [{"name": name, "resource_keys": [key], "metadata": {},
                   "ttl_seconds": 60, "nonconflict_proof": None}
                  for name, key in [(repo, repo), ("other", path)]]
        directory = self.orphan_recovery_fixture(keys=[path, repo])["run_dir"]
        live, calls = {}, []

        def acquire(who, subset, **kwargs):
            kwargs["_commit_precondition"]()
            calls.append(subset)
            if len(calls) == 2:
                raise KeyboardInterrupt
            key, = subset
            live[key] = self.lease(key, who)
            return {"owner_id": who, "leases": [live[key]]}

        def resume(digest="a" * 64):
            return pickup._acquire_scope_generation(
                successor, groups, lambda: run, run, directory, digest, dict(live),
            )

        with (
            mock.patch.object(pickup.resources, "inspect_resources", return_value=live),
            mock.patch.object(pickup.resources, "acquire_resources", side_effect=acquire),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaises(KeyboardInterrupt):
                resume()
            original = live[repo]
            with self.assertRaises(pickup.BureauPickupError):
                resume("b" * 64)
            live[repo] = {**original, "updated_at_unix": original["updated_at_unix"] + 1}
            with self.assertRaises(pickup.BureauPickupError):
                resume()
            live[repo] = original
            result = resume()
            self.assertEqual([[repo], [path], [path]], calls)
            self.assertEqual([live[path], original], result["leases"])
            release.assert_not_called()

    def test_orphan_scope_native_guard_after_claim_change(self):
        self._native_orphan_guard(with_path=True)

    def test_orphan_scope_single_native_guard_after_claim_change(self):
        self._native_orphan_guard(with_path=False)

    def _native_orphan_guard(self, *, with_path):
        import subprocess

        root = self.root / "repository"
        root.mkdir()
        key = f"repo:{root}"
        keys = [f"path:{root}/file", key] if with_path else [key]
        fixture = self.orphan_recovery_fixture(keys=keys)
        prior, status = fixture["intent"], fixture["orphaned"]
        run = status["run"]
        owner = prior["lease_owner_id"]
        old_group = pickup._preflight_acquisition_groups(prior, fixture["stored_request"])[0]
        now = int(time.time())
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            with mock.patch.object(pickup.resources, "_now", return_value=now - 100):
                original = pickup.resources.acquire_resources(
                    owner, [key], purpose=f"Bureau coordinated pickup {run['run_id']} group {key}",
                    ttl_seconds=60, metadata=old_group["metadata"],
                )["leases"][0]
            subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
            fixture["acquisition"]["leases"] = [original]
            status["stored_lease_binding"] = {
                "lease_binding_sha256": "d" * 64, "lease_snapshots": [pickup._lease_snapshot(original)],
            }
            transition = {
                "same_scope": True, "workspace_head": "b" * 40,
                "previous_intent_sha256": prior["intent_sha256"],
                "previous_lease_binding_sha256": "d" * 64, "orphan_observed_at_unix": now - 1,
            }
            successor = {**prior, "intent_sha256": "c" * 64,
                         "operator_approval": {"orphan_scope_amendment": transition}}
            groups = pickup._preflight_acquisition_groups(successor, fixture["stored_request"])
            linked = {
                "path": run["workspace_path"], "branch": run["workspace_branch"],
                "head": transition["workspace_head"], "is_main": False,
                "status": {"dirty": False}, "lifecycle_state": "managed_active_attention",
                "coordination": {"resource_leases": [], "tasks": [], "processes": []},
            }
            admission = pickup.work_admission
            assessor = pickup._scope_guard_admission(
                {**fixture, "coordination": status}, successor, run,
            )
            with (
                mock.patch.object(admission, "_default_inventory", return_value={"worktrees": [linked]}),
                mock.patch.object(admission, "_default_reconciliation", return_value={
                    "bindings": [], "pagination": {"has_more": False},
                    "source_snapshot": {"repository_errors": []}, "snapshot_sha256": "b" * 64,
                }),
            ):
                def acquire(check):
                    return pickup._acquire_scope_generation(
                        successor, groups, lambda: run, run, fixture["run_dir"], "e" * 64, {}, check,
                    )

                with self.assertRaises(admission.WorkAdmissionBlocked):
                    acquire(None)
                linked["status"]["dirty"] = True
                with self.assertRaises(admission.WorkAdmissionBlocked):
                    acquire(assessor)
                linked["status"]["dirty"] = False
                linked["head"] = "f" * 40
                with self.assertRaisesRegex(pickup.BureauPickupError, "guard-checkout-drift"):
                    acquire(assessor)
                linked["head"] = transition["workspace_head"]
                previous = None
                for state in ("managed_active_attention", "unclassified_clean"):
                    linked["lifecycle_state"] = state
                    with mock.patch.object(pickup.resources, "_now", return_value=now):
                        acquired = acquire(assessor)
                    snapshots = [pickup._lease_snapshot(row) for row in acquired["leases"]]
                    self.assertEqual(keys, [row["resource_key"] for row in snapshots])
                    self.assertNotEqual(original["metadata_sha256"], snapshots[-1]["metadata_sha256"])
                    if previous is not None:
                        for old, new in zip(previous, snapshots):
                            self.assertEqual(old["acquired_at_unix"], new["acquired_at_unix"])
                            self.assertNotEqual(old["metadata_sha256"], new["metadata_sha256"])
                        with self.assertRaises(RuntimeError):
                            pickup.resources.release_resources(owner, keys, expected_leases=previous)
                        self.assertEqual(keys, sorted(pickup.resources.inspect_resources(keys)))
                    previous = snapshots
                    by_key = {row["resource_key"]: row for row in snapshots}
                    renewed = []
                    for group in groups:
                        subset = group["resource_keys"]
                        old = [by_key[k] for k in subset]
                        options = dict(
                            purpose=f"Bureau coordinated pickup {run['run_id']} group {group['name']}",
                            ttl_seconds=group["ttl_seconds"], metadata=group["metadata"],
                            expected_current_leases=old, expected_original_leases=old,
                        )
                        rebind = pickup.resources.rebind_same_owner_resources
                        nonce_key = pickup.resources.SERVER_LEASE_GENERATION_NONCE_KEY
                        with self.assertRaisesRegex(ValueError, "server-owned"):
                            rebind(owner, subset, **{**options, "metadata": {nonce_key: "a" * 32}})
                        with self.assertRaisesRegex(RuntimeError, "generation differs"):
                            rebind(owner, subset, **{**options, "expected_original_leases": [
                                {**row, "metadata_sha256": "f" * 64} for row in old
                            ]})
                        with mock.patch.object(pickup.resources, "_now",
                                               return_value=old[0]["expires_at_unix"] + 1):
                            result = rebind(owner, subset, **options)
                        for row in result["leases"]:
                            before = by_key[row["resource_key"]]
                            self.assertEqual(row["metadata_sha256"], before["metadata_sha256"])
                            self.assertGreater(row["expires_at_unix"], before["expires_at_unix"])
                            renewed.append(pickup._lease_snapshot(row))
                    pickup.resources.release_resources(owner, keys, expected_leases=renewed)

    def test_orphan_scope_one_reviewed_file_lost_reply_and_recovery(self):
        keys = [f"path:{self.root}/repository/{name}" for name in ("a.py", "z.py")]
        self._exercise_scope_transport(keys, mixed=False, additive=True)

    def _exercise_scope_transport(self, keys, *, mixed, additive=False, retained=False):
        f = self.orphan_recovery_fixture(keys=keys, file_scope=additive)
        prior, status = f["intent"], f["orphaned"]
        status["lease"] = {"status": "terminal-released-or-expired"}
        status["stored_lease_binding"] = {
            "lease_binding_sha256": "d" * 64,
            "lease_snapshots": [{**pickup._lease_snapshot(row), "expires_at_unix": 50}
                                for row in f["acquisition"]["leases"]],
        }
        run = status["run"]
        spec, head = pickup._sha256(f["task"]), "b" * 40
        transition = {
            "run_id": run["run_id"], "same_scope": True, "added_resource_keys": [],
            "orphan_observed_at_unix": 60,
            "previous_intent_sha256": prior["intent_sha256"],
            "previous_lease_binding_sha256": "d" * 64, "workspace_head": head,
            "task_spec_sha256": spec, "previous_spec_sha256": spec,
            "previous_envelope_sha256": run["envelope_sha256"],
            "previous_updated_at": run["updated_at"], "plan_sha256": run["plan_sha256"],
            "previous_task_sha256": run["task_sha256"], "task_sha256": run["task_sha256"],
            "required_resource_keys": keys,
        }
        successor = {**prior, "operator_approval": {"orphan_scope_amendment": transition}}
        addition = None
        if additive:
            revised = json.loads(json.dumps(f["task"]))
            extra = f"path:{self.root}/repository/docs/generated/operator-context.v1.json"
            revised["execution"]["grabowski_resources"].append(extra)
            keys = sorted([*keys, extra])
            authority = {"kind": "bureau-state-store-task-specs", "revision": 2}
            for drift in (
                {**revised, "goal": "other goal"},
                {**revised, "execution": {**revised["execution"],
                 "grabowski_resources": [*keys, extra]}},
                {**revised, "execution": {**revised["execution"],
                 "grabowski_resources": [*prior["required_resource_keys"], "path:/elsewhere"]}},
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "task-drift"):
                    pickup._file_successor_proof(f["run_dir"], prior, drift, authority)
            addition = pickup._file_successor_proof(f["run_dir"], prior, revised, authority)
            self.assertEqual([extra], addition["added_resource_keys"])
            self.assertEqual(spec, addition["previous_spec_sha256"])
            spec = pickup._sha256(revised)
            with sqlite3.connect(self.coordination_root / "bureau.sqlite3") as test_store:
                test_store.execute(
                    "INSERT INTO task_spec_revisions VALUES(?,?,?,?,?,?,?)",
                    (revised["id"], 2, 1, spec, json.dumps(revised),
                     "operator-intake-reviewed-proposal", "2026-09-01T00:00:00Z"),
                )
                test_store.execute(
                    "UPDATE task_specs SET current_revision=2, spec_sha256=? WHERE task_id=?",
                    (spec, revised["id"]),
                )
            for field in ("same_scope", "previous_lease_binding_sha256", "orphan_observed_at_unix"):
                del transition[field]
            transition.update(addition, task_spec_sha256=spec,
                              publication_idempotency_key="operator-intake:" + "1" * 64)
            successor.update(required_resource_keys=keys, task_sha256=addition["task_sha256"])
        successor.pop("intent_sha256")
        claim = successor["intent_sha256"] = pickup._sha256(successor)
        amendment = {**transition, "intent_sha256": claim}
        digest = amendment["amendment_sha256"] = pickup._sha256(amendment)
        preview = {"status": "scope-amendment-preview", "intent": successor,
                   "amendment": amendment, "approval_decision": {"allowed": True}}
        for field, drift in (("lease_owner_id", "foreign"), ("required_resource_keys", keys[:-1])):
            altered = {**preview, "intent": {**successor, field: drift}}
            with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-scope-preview-drift"):
                pickup._checked_scope_preview(altered, prior, run, spec, head, "d" * 64, addition)
        if additive:
            for bad in ({"previous_spec_sha256": "8" * 64}, {"task_revision": 3},
                        {"publication_idempotency_key": "not-reviewed"}):
                bad_transition = {**transition, **bad}
                bad_intent = {**successor, "operator_approval": {
                    "orphan_scope_amendment": bad_transition,
                }}
                del bad_intent["intent_sha256"]
                bad_claim = bad_intent["intent_sha256"] = pickup._sha256(bad_intent)
                material = {**bad_transition, "intent_sha256": bad_claim}
                wrong = {**preview, "intent": bad_intent, "amendment": {
                    **material, "amendment_sha256": pickup._sha256(material),
                }}
                with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-scope-preview-drift"):
                    pickup._checked_scope_preview(wrong, prior, run, spec, head, "d" * 64, addition)
        owner = prior["lease_owner_id"]
        # A previous repair must remain intact without being replayed for the new claim.
        history = {}
        if not mixed:
            old = f["acquisition"]["leases"]
            expired = [{**row, "expires_at_unix": int(time.time()) - 1} for row in old]
            repaired = [{**row, "updated_at_unix": int(time.time())} for row in old]
            with (
                mock.patch.object(pickup.resources, "inspect_resource",
                                  side_effect=[None, None, *repaired]),
                mock.patch.object(pickup, "_persisted_resource_lease", side_effect=expired),
                mock.patch.object(pickup.resources, "rebind_same_owner_resources",
                                  return_value={"owner_id": owner, "resource_keys": keys,
                                                "metadata_sha256": old[0]["metadata_sha256"],
                                                "leases": repaired}),
            ):
                pickup._reacquire_orphaned_assignment_leases(
                    prior, f["stored_request"], f["acquisition"], f["run_dir"],
                    allow_expired_rebind=True,
                )
            history = {p: p.read_bytes() for p in f["run_dir"].glob("orphan-lease-*.json")}
        legacy = f["run_dir"] / "orphan-recovery.json"
        pickup._orphan_recovery_write_receipt(legacy, {
            "schema_version": pickup.SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_orphan_recovery",
            "status": "resumed-existing-assignment",
            "run_id": prior["run_id"], "task_id": prior["task_id"],
            "worker_id": prior["worker_id"], "claim_intent_sha256": prior["intent_sha256"],
        })
        history[legacy] = legacy.read_bytes()
        if not mixed:
            self.assertTrue(any("attempt-" in p.name for p in history))
        leases = [self.lease(k, owner, "c" * 64) for k in keys]
        binding = {"owner_id": owner, "resource_keys": keys,
                   "lease_snapshots": [pickup._lease_snapshot(row) for row in leases]}
        active = self.orphan_recovery_coordination(
            successor, {**f["journal_identity"], "envelope_sha256": "e" * 64,
                        "task_sha256": successor["task_sha256"]},
            state="assigned", error=None,
        )
        active["stored_lease_binding"] = binding
        for row in leases:
            group = row["resource_key"] if row["resource_key"].startswith("repo:") else "other"
            row["purpose"] = f"Bureau coordinated pickup {run['run_id']} group {group}"
        calls = []
        live = {}

        class InterruptedBeforeDispatch(BaseException):
            pass

        def invoke(args, **kw):
            self.assertEqual(prior["task_sha256"], args[args.index("--expected-task-sha256") + 1])
            if "--scope-amendment-apply" in args and len(calls) == 1:
                raise InterruptedBeforeDispatch
            calls.append(args)
            if "--scope-amendment-preview" in args:
                self.assertFalse(kw["mutation"])
                self.assertIn(spec, args)
                return preview
            self.assertTrue(kw["mutation"])
            self.assertEqual(["--scope-amendment-apply", digest], args[-2:])
            raise TimeoutError

        def acquire(bound_owner, bound_keys, **kw):
            self.assertEqual(owner, bound_owner)
            self.assertIn(bound_keys, [keys[-1:], keys[:-1]] if mixed else [keys])
            if bound_keys[0].startswith("repo:"):
                self.assertTrue(callable(kw["admission_assessor"]))
            self.assertEqual(claim, kw["metadata"]["claim_intent_sha256"])
            kw["_commit_precondition"]()
            subset = [row for row in leases if row["resource_key"] in bound_keys]
            self.assertTrue(all(row["purpose"] == kw["purpose"] for row in subset))
            live.update({row["resource_key"]: row for row in subset})
            return {"owner_id": owner, "leases": subset}

        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines",
                              side_effect=lambda *a: [head] if "rev-parse" in a else []),
            mock.patch.object(pickup, "_coordination_status",
                              side_effect=lambda *a, **k: active if len(calls) == 3 else status),
            mock.patch.object(pickup.bureau, "_invoke_bureau", side_effect=invoke),
            mock.patch.object(pickup.resources, "inspect_resources", return_value=live),
            mock.patch.object(
                pickup, "_persisted_resource_lease",
                side_effect=lambda key: live.get(key, {
                    **f["acquisition"]["leases"][0], "expires_at_unix": 50,
                }) if retained else live.get(key),
            ),
            mock.patch.object(pickup.resources, "inspect_resource",
                              side_effect=lambda key: live.get(key) if retained else leases[keys.index(key)]),
            mock.patch.object(pickup.resources, "acquire_resources", side_effect=acquire) as effect,
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
        ):
            with self.assertRaises(InterruptedBeforeDispatch):
                pickup._recover_orphaned_journal_before_claim(
                    f["current_request"], f["current_binding"], pickup._sha256(f["current_request"])
                )
            self.assertEqual(1, len(calls))
            self.assertEqual(keys, sorted(live))
            for _ in range(2):
                result = pickup._recover_orphaned_journal_before_claim(
                    f["current_request"], f["current_binding"], pickup._sha256(f["current_request"])
                )
                self.assertEqual((run["run_id"], claim),
                                 (result["run_id"], result["claim_intent_sha256"]))
            self.assertEqual(3, len(calls))
            self.assertEqual(2 if mixed and len(keys) > 1 else 1, effect.call_count)
            rebind.assert_not_called()
            active.update(blocking=True, lease={"status": "active-binding-drift"})
            with mock.patch.object(pickup, "_reacquire_orphaned_assignment_leases",
                                   side_effect=RuntimeError("repair reached")) as repair:
                with self.assertRaisesRegex(RuntimeError, "repair reached"):
                    pickup._recover_orphaned_journal_before_claim(
                        f["current_request"], f["current_binding"], pickup._sha256(f["current_request"])
                    )
                self.assertEqual(successor, repair.call_args.args[0])
                self.assertTrue(repair.call_args.kwargs["allow_expired_rebind"])
            active.update(blocking=False, lease={"status": "terminal-released-or-expired"})
            active["run"].update(state="orphaned", error=pickup.ORPHAN_RESUME_ERROR)
            again = pickup._journaled_orphan_recovery_candidate(f["current_request"], f["current_binding"])
            self.assertEqual(successor, again["intent"])
            self.assertEqual(claim, again["acquisition"]["claim_intent_sha256"])
            self.assertEqual("e" * 64, again["journal_identity"]["envelope_sha256"])
            self.assertFalse(again["already_resumed"])
            self.assertEqual(3, len(calls))
        directory = f["run_dir"]
        self.assertTrue(all(p.read_bytes() == raw for p, raw in history.items()))
        successes = list(directory.glob("orphan-recovery-*.json"))
        self.assertTrue(successes)
        for path in successes:
            pickup._orphan_recovery_receipt(path, {"claim_intent_sha256": claim})
        self.assertTrue(list(directory.glob(f"scope-{claim}-orphan-lease-recovery-live-*.json")))
        self.assertEqual(prior, pickup._read_bound_json(directory / "intent.json", label="intent"))
        self.assertEqual(successor, pickup._scope_document(directory, "intent"))
        self.assertEqual("e" * 64, pickup._journal_run_identity(directory, successor)["envelope_sha256"])
        binding["lease_snapshots"][0]["metadata_sha256"] = "0" * 64
        with self.assertRaises(pickup.BureauPickupError):
            pickup._confirmed_scope(directory, prior, f["journal_identity"], active)

    def test_orphan_recovery_resumes_same_run_before_new_claim(self) -> None:
        fixture = self.orphan_recovery_fixture()
        registry_before = (fixture["run_dir"] / "registry-binding.json").read_bytes()
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup,
                "_coordination_status",
                side_effect=[
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["resumed"],
                ],
            ) as status,
            mock.patch.object(
                pickup,
                "_resume_orphaned_run",
                return_value={
                    "status": "resumed",
                    "run": fixture["resumed"]["run"],
                },
            ) as resume,
        ):
            result = pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("resumed-existing-assignment", result["status"])
        self.assertEqual(fixture["intent"]["run_id"], result["run_id"])
        self.assertEqual(4, status.call_count)
        resume.assert_called_once()
        self.assertEqual(
            registry_before,
            (fixture["run_dir"] / "registry-binding.json").read_bytes(),
        )
        self.assertTrue((fixture["run_dir"] / "registry-binding-recovery.json").is_file())
        self.assertEqual(1, len(list(fixture["run_dir"].glob("orphan-recovery-*.json"))))

    def test_current_registry_revision_uses_state_store_for_task_missing_from_snapshot(self) -> None:
        fixture = self.orphan_recovery_fixture()
        state_store_only = self.orphan_recovery_binding(
            self.root / "state-store-only-registry",
            "2" * 40,
            fixture["task"],
            fixture["initiative"],
            include_task=False,
        )
        revision = REAL_CURRENT_REGISTRY_REVISION_PROOF(
            state_store_only,
            fixture["intent"],
            coordination_root=str(self.coordination_root),
        )
        self.assertEqual(fixture["intent"]["task_sha256"], revision["task_sha256"])
        self.assertEqual(fixture["intent"]["plan_sha256"], revision["plan_sha256"])
        self.assertEqual(
            "bureau-state-store-task-specs",
            revision["task_authority"]["kind"],
        )
        self.assertEqual(1, revision["task_authority"]["revision"])

    def test_existing_assignment_legacy_control_registry_selects_canonical_snapshot(self) -> None:
        task, initiative, _intent = self.orphan_recovery_documents()
        control_root = self.root / "control-main"
        control_root.mkdir()
        canonical = self.orphan_recovery_binding(
            self.root / "runtime-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        stored = pickup._explicit_registry_binding(str(control_root))
        control_head = "3" * 40
        control = {
            "status": "current",
            "control_root": str(control_root),
            "branch": "ops/bureau-control-main",
            "upstream": "origin/main",
            "head": control_head,
        }
        with (
            mock.patch.object(pickup.bureau_leases, "BUREAU_CONTROL_ROOT", control_root),
            mock.patch.object(
                pickup.bureau_leases,
                "inspect_bureau_control_checkout",
                return_value=control,
            ) as inspect_control,
            mock.patch.object(pickup, "_canonical_registry_binding", return_value=canonical),
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]) as ancestry,
        ):
            selected = pickup._existing_assignment_repair_revision_binding(stored)
        self.assertEqual(canonical, selected)
        inspect_control.assert_called_once_with(require_current=True)
        ancestry.assert_called_once_with(
            pickup.bureau_leases.BUREAU_REPOSITORY_ROOT,
            "merge-base",
            "--is-ancestor",
            "2" * 40,
            control_head,
        )

    def test_existing_assignment_successor_proof_rejects_tampered_canonical_identity(self) -> None:
        task, initiative, _intent = self.orphan_recovery_documents()
        control_root = self.root / "control-main-proof-tamper"
        control_root.mkdir()
        canonical = self.orphan_recovery_binding(
            self.root / "runtime-snapshot-proof-tamper",
            "2" * 40,
            task,
            initiative,
        )
        stored = pickup._explicit_registry_binding(str(control_root))
        control = {
            "status": "current",
            "control_root": str(control_root),
            "branch": "ops/bureau-control-main",
            "upstream": "origin/main",
            "head": "3" * 40,
        }
        with (
            mock.patch.object(pickup.bureau_leases, "BUREAU_CONTROL_ROOT", control_root),
            mock.patch.object(
                pickup.bureau_leases,
                "inspect_bureau_control_checkout",
                return_value=control,
            ),
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
        ):
            proof = pickup._legacy_control_registry_successor_proof(
                stored, canonical
            )
            tampered = json.loads(json.dumps(proof))
            tampered["canonical_registry_binding_identity"]["source_commit"] = (
                "4" * 40
            )
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup._validated_legacy_control_registry_successor_proof(
                    tampered
                )
        self.assertEqual(
            "existing-assignment-lease-repair-successor-proof-invalid",
            raised.exception.code,
        )

    def test_existing_assignment_repair_effective_request_preserves_historical_request(self) -> None:
        task, initiative, _intent = self.orphan_recovery_documents()
        canonical = self.orphan_recovery_binding(
            self.root / "effective-runtime-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        historical = {
            "registry_root": str(self.registry_root),
            "coordination_root": str(self.coordination_root),
            "worker_id": "operator-test",
        }
        before = dict(historical)
        effective = pickup._existing_assignment_repair_effective_request(
            historical, canonical
        )
        self.assertEqual(
            canonical["identity"]["registry_root"], effective["registry_root"]
        )
        self.assertEqual(before, historical)
        self.assertEqual(
            historical["coordination_root"], effective["coordination_root"]
        )

    def test_existing_assignment_repair_binding_drift_blocks_heartbeat_effect(self) -> None:
        binding, _managed, _tracked = self.canonical_registry_binding_fixture()
        intent = self.intent()
        request = pickup._normalize_request(self.request())
        journal_identity = {"envelope_sha256": "b" * 64}
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        receipt = {"receipt_sha256": "a" * 64}
        with (
            mock.patch.object(
                pickup.bureau,
                "_assert_managed_runtime_unchanged",
                side_effect=RuntimeError("runtime binding rotated"),
            ),
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            REAL_HEARTBEAT_LEASE_REPAIR(
                intent,
                request,
                {},
                binding,
                journal_identity,
                external,
                receipt,
            )
        self.assertEqual(
            "existing-assignment-lease-repair-heartbeat-outcome-unknown",
            raised.exception.code,
        )
        invoke.assert_not_called()

    def test_existing_assignment_arbitrary_explicit_registry_stays_fail_closed(self) -> None:
        explicit = pickup._explicit_registry_binding(str(self.registry_root))
        with mock.patch.object(
            pickup, "_canonical_registry_binding"
        ) as canonical:
            selected = pickup._existing_assignment_repair_revision_binding(explicit)
        self.assertIs(explicit, selected)
        canonical.assert_not_called()

    def test_existing_assignment_legacy_control_registry_rejects_nonancestor_runtime(self) -> None:
        task, initiative, _intent = self.orphan_recovery_documents()
        control_root = self.root / "control-main"
        control_root.mkdir()
        canonical = self.orphan_recovery_binding(
            self.root / "runtime-snapshot-nonancestor",
            "2" * 40,
            task,
            initiative,
        )
        stored = pickup._explicit_registry_binding(str(control_root))
        with (
            mock.patch.object(pickup.bureau_leases, "BUREAU_CONTROL_ROOT", control_root),
            mock.patch.object(
                pickup.bureau_leases,
                "inspect_bureau_control_checkout",
                return_value={
                    "status": "current",
                    "control_root": str(control_root),
                    "branch": "ops/bureau-control-main",
                    "upstream": "origin/main",
                    "head": "3" * 40,
                },
            ),
            mock.patch.object(pickup, "_canonical_registry_binding", return_value=canonical),
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=None),
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup._existing_assignment_repair_revision_binding(stored)
        self.assertEqual(
            "existing-assignment-lease-repair-canonical-source-not-ancestor",
            raised.exception.code,
        )

    def test_current_registry_revision_state_store_only_rejects_task_digest_drift(self) -> None:
        fixture = self.orphan_recovery_fixture()
        state_store_only = self.orphan_recovery_binding(
            self.root / "state-store-only-drift-registry",
            "2" * 40,
            fixture["task"],
            fixture["initiative"],
            include_task=False,
        )
        changed = dict(fixture["task"])
        changed["goal"] = "state store only changed task"
        spec_sha256 = pickup._sha256(changed)
        database = self.coordination_root / "bureau.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "INSERT INTO task_spec_revisions VALUES(?,?,?,?,?,?,?)",
                (
                    fixture["task"]["id"],
                    2,
                    1,
                    spec_sha256,
                    json.dumps(changed, sort_keys=True, separators=(",", ":")),
                    "test-state-store-only-drift",
                    "2026-08-21T00:01:00Z",
                ),
            )
            connection.execute(
                "UPDATE task_specs SET current_revision=?,spec_sha256=?,updated_at=? "
                "WHERE task_id=?",
                (
                    2,
                    spec_sha256,
                    "2026-08-21T00:01:00Z",
                    fixture["task"]["id"],
                ),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaises(pickup.BureauPickupError) as raised:
            REAL_CURRENT_REGISTRY_REVISION_PROOF(
                state_store_only,
                fixture["intent"],
                coordination_root=str(self.coordination_root),
            )
        self.assertEqual("orphan-recovery-task-drift", raised.exception.code)

    def test_existing_assignment_legacy_control_registry_rejects_dirty_or_stale_checkout(self) -> None:
        task, initiative, _intent = self.orphan_recovery_documents()
        control_root = self.root / "control-main-unavailable"
        control_root.mkdir()
        canonical = self.orphan_recovery_binding(
            self.root / "runtime-snapshot-unavailable-control",
            "2" * 40,
            task,
            initiative,
        )
        stored = pickup._explicit_registry_binding(str(control_root))
        for cause_code in ("control-checkout-dirty", "control-checkout-stale"):
            with (
                self.subTest(cause_code=cause_code),
                mock.patch.object(pickup.bureau_leases, "BUREAU_CONTROL_ROOT", control_root),
                mock.patch.object(
                    pickup.bureau_leases,
                    "inspect_bureau_control_checkout",
                    side_effect=pickup.bureau_leases.BureauLeaseContractError(cause_code),
                ),
                mock.patch.object(
                    pickup, "_canonical_registry_binding", return_value=canonical
                ),
                self.assertRaises(pickup.BureauPickupError) as raised,
            ):
                pickup._existing_assignment_repair_revision_binding(stored)
            self.assertEqual(
                "existing-assignment-lease-repair-control-registry-unavailable",
                raised.exception.code,
            )
            self.assertEqual(cause_code, raised.exception.details["cause_code"])

    def test_existing_assignment_legacy_control_registry_rejects_noncanonical_current_binding(self) -> None:
        control_root = self.root / "control-main-noncanonical"
        current_root = self.root / "current-explicit-registry"
        control_root.mkdir()
        current_root.mkdir()
        stored = pickup._explicit_registry_binding(str(control_root))
        current = pickup._explicit_registry_binding(str(current_root))
        with (
            mock.patch.object(pickup.bureau_leases, "BUREAU_CONTROL_ROOT", control_root),
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._legacy_control_registry_successor_proof(stored, current)
        self.assertEqual(
            "existing-assignment-lease-repair-current-registry-not-canonical",
            raised.exception.code,
        )

    def test_orphan_recovery_rejects_current_task_drift_before_lease_effect(self,
    ) -> None:
        fixture = self.orphan_recovery_fixture()
        changed = dict(fixture["task"])
        changed["goal"] = "changed task"
        drift_binding = self.orphan_recovery_binding(
            self.root / "drift-registry",
            "3" * 40,
            changed,
            fixture["initiative"],
        )
        with self.assertRaises(pickup.BureauPickupError) as raised:
            pickup._current_registry_revision_proof(
                drift_binding, fixture["intent"]
            )
        self.assertEqual("orphan-recovery-task-drift", raised.exception.code)

    def test_orphan_recovery_rejects_terminal_task_before_lease_effect(self) -> None:
        fixture = self.orphan_recovery_fixture()
        state_root = Path(fixture["current_request"]["coordination_root"])
        terminal = dict(fixture["task"])
        terminal["state"] = "cancelled"
        spec_sha256 = pickup._sha256(terminal)
        database = state_root / "bureau.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "INSERT INTO task_spec_revisions VALUES(?,?,?,?,?,?,?)",
                (
                    "TEST-T001",
                    2,
                    1,
                    spec_sha256,
                    json.dumps(terminal, sort_keys=True, separators=(",", ":")),
                    "test-terminal",
                    "2026-08-21T00:01:00Z",
                ),
            )
            connection.execute(
                "UPDATE task_specs SET current_revision=?,spec_sha256=?,updated_at=? "
                "WHERE task_id=?",
                (2, spec_sha256, "2026-08-21T00:01:00Z", "TEST-T001"),
            )
            connection.commit()
        finally:
            connection.close()
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup, "_coordination_status", return_value=fixture["orphaned"]
            ),
            mock.patch.object(
                pickup, "_reacquire_orphaned_assignment_leases"
            ) as reacquire,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("orphan-recovery-task-terminal", raised.exception.code)
        self.assertEqual("cancelled", raised.exception.details["task_state"])
        reacquire.assert_not_called()

    def test_orphan_recovery_uses_state_store_task_spec_authority(self) -> None:
        fixture = self.orphan_recovery_fixture()
        state_root = Path(fixture["current_request"]["coordination_root"])
        changed = dict(fixture["task"])
        changed["goal"] = "state store changed task"
        spec_sha256 = pickup._sha256(changed)
        database = state_root / "bureau.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "INSERT INTO task_spec_revisions VALUES(?,?,?,?,?,?,?)",
                (
                    "TEST-T001",
                    2,
                    1,
                    spec_sha256,
                    json.dumps(changed, sort_keys=True, separators=(",", ":")),
                    "test-update",
                    "2026-08-21T00:01:00Z",
                ),
            )
            connection.execute(
                "UPDATE task_specs SET current_revision=?,spec_sha256=?,updated_at=? "
                "WHERE task_id=?",
                (2, spec_sha256, "2026-08-21T00:01:00Z", "TEST-T001"),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaises(pickup.BureauPickupError) as raised:
            pickup._current_registry_revision_proof(
                fixture["current_binding"],
                fixture["intent"],
                coordination_root=str(state_root),
            )
        self.assertEqual("orphan-recovery-task-drift", raised.exception.code)

    def test_orphan_recovery_registry_receipts_chain_across_descendant_deploys(self,
    ) -> None:
        fixture = self.orphan_recovery_fixture()
        candidate = {
            "run_dir": fixture["run_dir"],
            "stored_binding": fixture["stored_binding"],
            "intent": fixture["intent"],
            "journal_identity": fixture["journal_identity"],
        }
        ancestry_one = {
            "repository": str(pickup.bureau_leases.BUREAU_REPOSITORY_ROOT),
            "stored_source_commit": "1" * 40,
            "current_source_commit": "2" * 40,
            "stored_registry_binding_sha256": fixture["stored_binding"]["identity"][
                "binding_sha256"
            ],
            "current_registry_binding_sha256": fixture["current_binding"]["identity"][
                "binding_sha256"
            ],
            "ancestor_proven": True,
        }
        revision_one = pickup._current_registry_revision_proof(
            fixture["current_binding"],
            fixture["intent"],
            coordination_root=fixture["current_request"]["coordination_root"],
        )
        first = pickup._ensure_registry_binding_recovery_receipt(
            candidate, fixture["current_binding"], ancestry_one, revision_one
        )
        first_path = fixture["run_dir"] / "registry-binding-recovery.json"
        first_bytes = first_path.read_bytes()

        next_binding = self.orphan_recovery_binding(
            self.root / "next-registry",
            "3" * 40,
            fixture["task"],
            fixture["initiative"],
        )
        ancestry_two = {
            **ancestry_one,
            "current_source_commit": "3" * 40,
            "current_registry_binding_sha256": next_binding["identity"][
                "binding_sha256"
            ],
        }
        revision_two = pickup._current_registry_revision_proof(
            next_binding,
            fixture["intent"],
            coordination_root=fixture["current_request"]["coordination_root"],
        )
        with mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]):
            second = pickup._ensure_registry_binding_recovery_receipt(
                candidate, next_binding, ancestry_two, revision_two
            )

        self.assertEqual(first_bytes, first_path.read_bytes())
        self.assertEqual(first["receipt_sha256"], second["predecessor_receipt_sha256"])
        successor = fixture["run_dir"] / (
            "registry-binding-recovery-"
            f"{next_binding['identity']['binding_sha256'][:16]}.json"
        )
        self.assertTrue(successor.is_file())
        self.assertNotEqual(first["receipt_sha256"], second["receipt_sha256"])
        chain = pickup._registry_recovery_receipt_chain(candidate)
        self.assertEqual(
            [first["receipt_sha256"], second["receipt_sha256"]],
            [item["receipt_sha256"] for item in chain],
        )

    def test_orphan_recovery_registry_receipt_chain_rejects_rollback(self) -> None:
        fixture = self.orphan_recovery_fixture()
        candidate = {
            "run_dir": fixture["run_dir"],
            "stored_binding": fixture["stored_binding"],
            "intent": fixture["intent"],
            "journal_identity": fixture["journal_identity"],
        }
        ancestry_one = {
            "repository": str(pickup.bureau_leases.BUREAU_REPOSITORY_ROOT),
            "stored_source_commit": "1" * 40,
            "current_source_commit": "2" * 40,
            "stored_registry_binding_sha256": fixture["stored_binding"]["identity"][
                "binding_sha256"
            ],
            "current_registry_binding_sha256": fixture["current_binding"]["identity"][
                "binding_sha256"
            ],
            "ancestor_proven": True,
        }
        revision_one = pickup._current_registry_revision_proof(
            fixture["current_binding"],
            fixture["intent"],
            coordination_root=fixture["current_request"]["coordination_root"],
        )
        pickup._ensure_registry_binding_recovery_receipt(
            candidate, fixture["current_binding"], ancestry_one, revision_one
        )
        next_binding = self.orphan_recovery_binding(
            self.root / "rollback-next-registry",
            "3" * 40,
            fixture["task"],
            fixture["initiative"],
        )
        ancestry_two = {
            **ancestry_one,
            "current_source_commit": "3" * 40,
            "current_registry_binding_sha256": next_binding["identity"][
                "binding_sha256"
            ],
        }
        revision_two = pickup._current_registry_revision_proof(
            next_binding,
            fixture["intent"],
            coordination_root=fixture["current_request"]["coordination_root"],
        )
        with mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]):
            pickup._ensure_registry_binding_recovery_receipt(
                candidate, next_binding, ancestry_two, revision_two
            )
        with self.assertRaises(pickup.BureauPickupError) as raised:
            pickup._ensure_registry_binding_recovery_receipt(
                candidate, fixture["current_binding"], ancestry_one, revision_one
            )
        self.assertEqual(
            "orphan-recovery-registry-receipt-lineage-drift", raised.exception.code
        )
        self.assertEqual("registry-binding-rollback", raised.exception.details["reason"])

    def test_orphan_recovery_registry_receipt_chain_rejects_fork(self) -> None:
        fixture = self.orphan_recovery_fixture()
        candidate = {
            "run_dir": fixture["run_dir"],
            "stored_binding": fixture["stored_binding"],
            "intent": fixture["intent"],
            "journal_identity": fixture["journal_identity"],
        }
        ancestry_one = {
            "repository": str(pickup.bureau_leases.BUREAU_REPOSITORY_ROOT),
            "stored_source_commit": "1" * 40,
            "current_source_commit": "2" * 40,
            "stored_registry_binding_sha256": fixture["stored_binding"]["identity"][
                "binding_sha256"
            ],
            "current_registry_binding_sha256": fixture["current_binding"]["identity"][
                "binding_sha256"
            ],
            "ancestor_proven": True,
        }
        revision_one = pickup._current_registry_revision_proof(
            fixture["current_binding"],
            fixture["intent"],
            coordination_root=fixture["current_request"]["coordination_root"],
        )
        pickup._ensure_registry_binding_recovery_receipt(
            candidate, fixture["current_binding"], ancestry_one, revision_one
        )
        fork_binding = self.orphan_recovery_binding(
            self.root / "fork-registry",
            "4" * 40,
            fixture["task"],
            fixture["initiative"],
        )
        fork_ancestry = {
            **ancestry_one,
            "current_source_commit": "4" * 40,
            "current_registry_binding_sha256": fork_binding["identity"][
                "binding_sha256"
            ],
        }
        fork_revision = pickup._current_registry_revision_proof(
            fork_binding,
            fixture["intent"],
            coordination_root=fixture["current_request"]["coordination_root"],
        )
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=None),
            self.assertRaisesRegex(
                pickup.BureauPickupError,
                "orphan-recovery-registry-receipt-lineage-drift",
            ),
        ):
            pickup._ensure_registry_binding_recovery_receipt(
                candidate, fork_binding, fork_ancestry, fork_revision
            )

    def test_orphan_recovery_rejects_nonancestor_registry(self) -> None:
        fixture = self.orphan_recovery_fixture()
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=None),
            self.assertRaisesRegex(
                pickup.BureauPickupError,
                "orphan-recovery-registry-source-not-ancestor",
            ),
        ):
            pickup._registry_successor_proof(
                fixture["stored_binding"], fixture["current_binding"]
            )

    def test_orphan_recovery_rejects_foreign_live_lease(self) -> None:
        repository = self.root / "repository"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        foreign = {
            **self.lease(key, "foreign-owner"),
            "purpose": "foreign work",
        }
        with (
            mock.patch.object(pickup.resources, "inspect_resource", return_value=foreign),
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            self.assertRaisesRegex(
                pickup.BureauPickupError, "orphan-recovery-lease-foreign-owner"
            ),
        ):
            pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
        rebind.assert_not_called()
        acquire.assert_not_called()

    def test_orphan_recovery_rejects_missing_lease_history_before_acquire(self) -> None:
        repository = self.root / "repository-missing-history"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        with (
            mock.patch.object(pickup.resources, "inspect_resource", return_value=None),
            mock.patch.object(pickup, "_persisted_resource_lease", return_value=None),
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
        self.assertEqual(
            "orphan-recovery-expired-lease-history-missing", raised.exception.code
        )
        rebind.assert_not_called()
        acquire.assert_not_called()

    def test_orphan_recovery_preflights_all_groups_before_any_rebind(self) -> None:
        repository = self.root / "repository"
        repo_key = f"repo:{repository}"
        bureau_key = pickup.bureau_leases.BUREAU_MERGE_GATE_KEY
        fixture = self.orphan_recovery_fixture(keys=[bureau_key, repo_key])
        originals = {
            item["resource_key"]: item for item in fixture["acquisition"]["leases"]
        }
        expired_bureau = {
            **pickup._lease_snapshot(originals[bureau_key]),
            "purpose": originals[bureau_key]["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        foreign_repo = {
            **pickup._lease_snapshot(originals[repo_key]),
            "owner_id": "foreign-owner",
            "purpose": originals[repo_key]["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None, None]
            ),
            mock.patch.object(
                pickup,
                "_persisted_resource_lease",
                side_effect=[expired_bureau, foreign_repo],
            ),
            mock.patch.object(
                pickup.resources, "rebind_same_owner_resources"
            ) as rebind,
            mock.patch.object(pickup.resources, "renew_resources") as renew,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
        self.assertEqual("orphan-recovery-lease-foreign-owner", raised.exception.code)
        rebind.assert_not_called()
        renew.assert_not_called()

    def test_orphan_recovery_rechecks_run_after_lease_preflight_before_effect(self,
    ) -> None:
        repository = self.root / "repository-run-guard"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        original = fixture["acquisition"]["leases"][0]
        expired = {
            **pickup._lease_snapshot(original),
            "purpose": original["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        terminal = self.orphan_recovery_coordination(
            fixture["intent"],
            fixture["journal_identity"],
            state="cancelled",
            error=None,
        )
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup,
                "_coordination_status",
                side_effect=[fixture["orphaned"], terminal],
            ) as status,
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ) as inspect_resource,
            mock.patch.object(
                pickup, "_persisted_resource_lease", return_value=expired
            ) as persisted,
            mock.patch.object(
                pickup.resources, "rebind_same_owner_resources"
            ) as rebind,
            mock.patch.object(pickup.resources, "renew_resources") as renew,
            mock.patch.object(pickup, "_resume_orphaned_run") as resume,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("orphan-recovery-run-not-eligible", raised.exception.code)
        self.assertEqual(2, status.call_count)
        inspect_resource.assert_called_once_with(key)
        persisted.assert_called_once_with(key)
        rebind.assert_not_called()
        renew.assert_not_called()
        resume.assert_not_called()

    def test_orphan_recovery_rechecks_task_after_lease_preflight_before_effect(self,
    ) -> None:
        repository = self.root / "repository-task-guard"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        original = fixture["acquisition"]["leases"][0]
        expired = {
            **pickup._lease_snapshot(original),
            "purpose": original["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        database = (
            Path(fixture["current_request"]["coordination_root"]) / "bureau.sqlite3"
        )

        def terminalize_during_preflight(_key):
            terminal = dict(fixture["task"])
            terminal["state"] = "cancelled"
            spec_sha256 = pickup._sha256(terminal)
            connection = sqlite3.connect(database)
            try:
                connection.execute(
                    "INSERT INTO task_spec_revisions VALUES(?,?,?,?,?,?,?)",
                    (
                        terminal["id"],
                        2,
                        1,
                        spec_sha256,
                        json.dumps(terminal, sort_keys=True, separators=(",", ":")),
                        "test-pre-effect-terminal",
                        "2026-08-21T00:02:00Z",
                    ),
                )
                connection.execute(
                    "UPDATE task_specs SET current_revision=?,spec_sha256=?,updated_at=? "
                    "WHERE task_id=?",
                    (2, spec_sha256, "2026-08-21T00:02:00Z", terminal["id"]),
                )
                connection.commit()
            finally:
                connection.close()
            return None

        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup, "_coordination_status", return_value=fixture["orphaned"]
            ) as status,
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=terminalize_during_preflight,
            ) as inspect_resource,
            mock.patch.object(
                pickup, "_persisted_resource_lease", return_value=expired
            ) as persisted,
            mock.patch.object(
                pickup.resources, "rebind_same_owner_resources"
            ) as rebind,
            mock.patch.object(pickup.resources, "renew_resources") as renew,
            mock.patch.object(pickup, "_resume_orphaned_run") as resume,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("orphan-recovery-task-terminal", raised.exception.code)
        self.assertEqual("cancelled", raised.exception.details["task_state"])
        status.assert_called_once()
        inspect_resource.assert_called_once_with(key)
        persisted.assert_called_once_with(key)
        rebind.assert_not_called()
        renew.assert_not_called()
        resume.assert_not_called()

    def test_orphan_recovery_rejects_wrong_reason_or_external_binding(self) -> None:
        fixture = self.orphan_recovery_fixture()
        cases = [
            (
                self.orphan_recovery_coordination(
                    fixture["intent"],
                    fixture["journal_identity"],
                    error="manual orphan",
                ),
                "orphan-recovery-run-not-eligible",
            ),
            (
                self.orphan_recovery_coordination(
                    fixture["intent"],
                    fixture["journal_identity"],
                    external={
                        "external_system": "agent",
                        "external_id": "ext-1",
                        "external_state": "running",
                        "external_observed_at": "2026-08-20T07:00:00Z",
                    },
                ),
                "orphan-recovery-external-binding-present",
            ),
        ]
        for coordination, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(pickup.BureauPickupError) as raised:
                    pickup._validate_recoverable_orphan(
                        coordination,
                        fixture["intent"],
                        fixture["acquisition"],
                        fixture["journal_identity"],
                    )
                self.assertEqual(code, raised.exception.code)

    def test_orphan_recovery_resume_failure_reads_back_without_duplicate(self) -> None:
        fixture = self.orphan_recovery_fixture()
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup,
                "_coordination_status",
                side_effect=[
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["orphaned"],
                ],
            ) as status,
            mock.patch.object(
                pickup,
                "_resume_orphaned_run",
                side_effect=RuntimeError("response lost or resume failed"),
            ) as resume,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("orphan-recovery-resume-failed", raised.exception.code)
        self.assertFalse(raised.exception.details["duplicate_run_created"])
        self.assertEqual(4, status.call_count)
        resume.assert_called_once()

    def test_orphan_recovery_expired_lease_uses_same_owner_rebind(self) -> None:
        repository = self.root / "repository"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        original = fixture["acquisition"]["leases"][0]
        expired = {
            **pickup._lease_snapshot(original),
            "purpose": original["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        rebound = {
            **original,
            "updated_at_unix": int(time.time()),
            "expires_at_unix": int(time.time()) + 300,
        }
        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[None, rebound],
            ),
            mock.patch.object(
                pickup, "_persisted_resource_lease", return_value=expired
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": fixture["intent"]["lease_owner_id"],
                    "resource_keys": [key],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [rebound],
                },
            ) as rebind,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            receipt = pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
        self.assertEqual("same-owner-rebind", receipt["actions"][0]["method"])
        rebind.assert_called_once()
        acquire.assert_not_called()

    def test_orphan_recovery_lease_receipt_is_stable_across_retry(self) -> None:
        repository = self.root / "repository"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        original = fixture["acquisition"]["leases"][0]
        expired = {
            **pickup._lease_snapshot(original),
            "purpose": original["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        rebound = {
            **original,
            "updated_at_unix": int(time.time()),
            "expires_at_unix": int(time.time()) + 300,
        }
        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[None, rebound, rebound, rebound],
            ),
            mock.patch.object(
                pickup, "_persisted_resource_lease", return_value=expired
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": fixture["intent"]["lease_owner_id"],
                    "resource_keys": [key],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [rebound],
                },
            ) as rebind,
        ):
            first = pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
            second = pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
        self.assertEqual(first["receipt_sha256"], second["receipt_sha256"])
        self.assertEqual("same-owner-rebind", second["actions"][0]["method"])
        rebind.assert_called_once()

    def test_orphan_recovery_repeated_lease_generations(self) -> None:
        key = f"repo:{self.root / 'repository'}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        original = fixture["acquisition"]["leases"][0]
        clock = [int(time.time())]
        current = {**original, "expires_at_unix": clock[0] - 1}

        def inspect(resource_key):
            self.assertEqual(key, resource_key)
            return dict(current) if current["expires_at_unix"] > clock[0] else None

        def persisted(resource_key):
            self.assertEqual(key, resource_key)
            return dict(current)

        def rebind(owner, keys, **kwargs):
            self.assertEqual(fixture["intent"]["lease_owner_id"], owner)
            self.assertEqual([key], keys)
            self.assertEqual([pickup._lease_snapshot(current)],
                             kwargs["expected_current_leases"])
            current.update(updated_at_unix=clock[0], expires_at_unix=clock[0] + 300)
            return {"owner_id": owner, "resource_keys": keys,
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [dict(current)]}

        def recover():
            result = pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"], fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
            self.assertEqual("resumed-existing-assignment", result["status"])
            self.assertEqual(fixture["intent"]["run_id"], result["run_id"])
            self.assertIsNotNone(inspect(key))
            return result["orphan_recovery_receipt_sha256"]

        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(pickup, "_coordination_status", return_value=fixture["resumed"]),
            mock.patch.object(pickup.resources, "_now", side_effect=lambda: clock[0]),
            mock.patch.object(pickup.resources, "inspect_resource", side_effect=inspect),
            mock.patch.object(pickup, "_persisted_resource_lease", side_effect=persisted),
            mock.patch.object(pickup.resources, "rebind_same_owner_resources",
                              side_effect=rebind) as effect,
            mock.patch.object(pickup.resources, "release_resources", return_value={"released": [], "snapshot_guarded": True}) as release,
            mock.patch.object(pickup, "_resume_orphaned_run") as resume,
        ):
            first = recover()
            historical = {p.name: p.read_bytes() for p in fixture["run_dir"].glob("orphan-*.json")}
            self.assertEqual(first, recover())
            self.assertEqual(1, effect.call_count)
            clock[0] += 301
            attempt_path, = fixture["run_dir"].glob("orphan-lease-attempt-*.json")
            original_attempt = attempt_path.read_bytes()
            attempt_path.unlink()
            try:
                with self.assertRaisesRegex(
                    pickup.BureauPickupError, "orphan-recovery-attempt-child-unbound"
                ):
                    recover()
                self.assertEqual(1, effect.call_count)
            finally:
                attempt_path.write_bytes(original_attempt)
                attempt_path.chmod(0o600)
            effect_path, = fixture["run_dir"].glob("orphan-lease-effect-*.json")
            unexpected = effect_path.with_name(
                effect_path.name.rsplit("-", 1)[0] + "-99.json"
            )
            unexpected.write_bytes(effect_path.read_bytes())
            unexpected.chmod(0o600)
            try:
                with self.assertRaisesRegex(
                    pickup.BureauPickupError, "orphan-recovery-attempt-child-unbound"
                ):
                    recover()
                self.assertEqual(1, effect.call_count)
            finally:
                unexpected.unlink()
            receipt_path, = fixture["run_dir"].glob("orphan-lease-recovery-*.json")
            original_receipt = receipt_path.read_bytes()
            contradictory = json.loads(original_receipt)
            contradictory.pop("receipt_sha256")
            contradictory["actions"] = []
            contradictory["receipt_sha256"] = pickup._sha256(contradictory)
            receipt_path.write_bytes(pickup._canonical_json(contradictory))
            try:
                with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-recovery-journal-drift"):
                    recover()
                self.assertEqual(1, effect.call_count)
            finally:
                receipt_path.write_bytes(original_receipt)
            second = recover()
            self.assertNotEqual(first, second)
            self.assertEqual(second, recover())
            self.assertEqual(2, effect.call_count)
            for name, contents in historical.items():
                self.assertEqual(contents, (fixture["run_dir"] / name).read_bytes())
            # Process loss after durable pre-effect intent, before any CAS.
            clock[0] += 301
            real_write = pickup._write_bound_json
            def interrupted_before_effect(path, value):
                result = real_write(path, value)
                if path.name.startswith("orphan-lease-attempt-"):
                    raise OSError("interrupted before dispatch")
                return result
            with mock.patch.object(pickup, "_write_bound_json", side_effect=interrupted_before_effect):
                with self.assertRaisesRegex(OSError, "interrupted before dispatch"):
                    recover()
            self.assertEqual(2, effect.call_count)
            third = recover()
            self.assertEqual(third, recover())
            self.assertEqual(3, effect.call_count)

            # Process loss after a journaled CAS, before the aggregate result.
            clock[0] += 301
            def interrupted_after_effect(path, value):
                if path.name.startswith("orphan-lease-recovery-"):
                    raise OSError("interrupted before aggregate")
                return real_write(path, value)
            with mock.patch.object(pickup, "_write_bound_json", side_effect=interrupted_after_effect):
                with self.assertRaisesRegex(OSError, "interrupted before aggregate"):
                    recover()
            self.assertEqual(4, effect.call_count)
            fourth = recover()
            self.assertNotEqual(third, fourth)
            self.assertEqual(fourth, recover())
            self.assertEqual(4, effect.call_count)

            # A changed snapshot without a durable effect receipt is ambiguous.
            # Do not silently adopt it or issue another CAS.
            clock[0] += 301
            def lost_reply(*args, **kwargs):
                rebind(*args, **kwargs)
                raise OSError("lost rebind response")
            effect.side_effect = lost_reply
            with self.assertRaisesRegex(OSError, "lost rebind response"):
                recover()
            with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-recovery-attempt-effect-uncertain"):
                recover()
            self.assertEqual(5, effect.call_count)
            for name, contents in historical.items():
                self.assertEqual(contents, (fixture["run_dir"] / name).read_bytes())
            release.assert_not_called()
            resume.assert_not_called()

    def test_orphan_recovery_preserves_legacy_receipts_without_reusing_stale_evidence(self) -> None:
        fixture = self.orphan_recovery_fixture()
        intent = fixture["intent"]
        run_dir = fixture["run_dir"]
        lease = {
            "schema_version": pickup.SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_orphan_lease_recovery",
            "run_id": intent["run_id"], "task_id": intent["task_id"],
            "owner_id": intent["lease_owner_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": [], "actions": [], "lease_identities": [],
        }
        lease["receipt_sha256"] = pickup._sha256(lease)
        success = {
            "schema_version": pickup.SCHEMA_VERSION,
            "kind": "grabowski_bureau_pickup_orphan_recovery",
            "status": "resumed-existing-assignment",
            "run_id": intent["run_id"], "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "registry_binding_recovery_receipt_sha256": "a" * 64,
            "lease_recovery_receipt_sha256": lease["receipt_sha256"],
            "run_readback_sha256": "b" * 64,
            "response_loss_recovered": False,
            "resume_effect_skipped_already_active": True,
        }
        success["receipt_sha256"] = pickup._sha256(success)
        legacy = {"orphan-lease-recovery.json": lease, "orphan-recovery.json": success}
        for filename, payload in legacy.items():
            pickup._write_bound_json(run_dir / filename, payload)
        old = {filename: (run_dir / filename).read_bytes() for filename in legacy}
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(pickup, "_coordination_status", return_value=fixture["resumed"]),
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
            mock.patch.object(pickup, "_resume_orphaned_run") as resume,
        ):
            result = pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"], fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertNotEqual(success["receipt_sha256"], result["orphan_recovery_receipt_sha256"])
        new_path, = run_dir.glob("orphan-recovery-*.json")
        fresh = json.loads(new_path.read_bytes())
        self.assertEqual(result["run_readback_sha256"], fresh["run_readback_sha256"])
        self.assertNotEqual(lease["receipt_sha256"], fresh["lease_recovery_receipt_sha256"])
        for filename, data in old.items():
            self.assertEqual(data, (run_dir / filename).read_bytes())
        rebind.assert_not_called()
        resume.assert_not_called()

    def test_orphan_recovery_retry_after_prior_resume_skips_second_effect(self) -> None:
        fixture = self.orphan_recovery_fixture()
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup,
                "_coordination_status",
                side_effect=[
                    fixture["resumed"],
                    fixture["resumed"],
                    fixture["resumed"],
                ],
            ) as status,
            mock.patch.object(pickup, "_resume_orphaned_run") as resume,
        ):
            result = pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("resumed-existing-assignment", result["status"])
        self.assertEqual(fixture["intent"]["run_id"], result["run_id"])
        self.assertEqual("already-active", result["commit"]["status"])
        self.assertTrue(result["orphan_recovery_receipt_sha256"])
        self.assertEqual(3, status.call_count)
        resume.assert_not_called()

    def test_orphan_recovery_compensated_commit_is_not_an_assignment(self) -> None:
        key = "path:" + str(self.root / "ci-file")
        fixture = self.orphan_recovery_fixture(keys=[key])
        run_dir = fixture["run_dir"]
        intent = fixture["intent"]
        owner = intent["lease_owner_id"]
        lease = fixture["acquisition"]["leases"][0]
        missing = {"status": "failed", "code": "state-error",
                   "detail": "unknown run " + intent["run_id"]}
        failure = {"status": "failed", "effect_started": True, "ambiguity": True}
        (run_dir / "commit-result.json").unlink()
        pickup._write_bound_json(run_dir / "commit-result.json", failure)
        pickup._write_bound_json(run_dir / "commit-readback.json", missing)
        good = {"required": True, "status": "released", "result": {
            "owner_id": owner, "force": False, "released": [lease]}}
        cases = (
            ("compensated", good, missing, None, True),
            ("foreign current lease", good, missing, {**lease, "owner_id": "foreign"}, True),
            ("still owned", good, missing, lease, False),
            ("new run exists", good, fixture["resumed"], None, False),
            ("uncertain readback", good, {"status": "unknown", "code": "runtime-timeout"}, None, False),
            ("wrong missing run", good, {**missing, "detail": "unknown run BUR-RUN-20260918T051636Z-28a07139b1"}, None, False),
            ("partial release", {**good, "result": {**good["result"], "released": []}}, missing, None, False),
            ("wrong compensation owner", {**good, "result": {**good["result"], "owner_id": "foreign"}}, missing, None, False),
            ("changed lease identity", {**good, "result": {**good["result"], "released": [{**lease, "metadata_sha256": "b" * 64}]}}, missing, None, False),
            ("failed compensation", {**good, "status": "release-failed"}, missing, None, False),
        )
        for label, compensation, fresh, live, expected in cases:
            with self.subTest(label=label):
                (run_dir / "compensation.json").unlink(missing_ok=True)
                pickup._write_bound_json(run_dir / "compensation.json", compensation)
                with (
                    mock.patch.object(pickup, "_coordination_status", return_value=fresh),
                    mock.patch.object(pickup.resources, "inspect_resource", return_value=live),
                    mock.patch.object(pickup.resources, "release_resources") as release,
                    mock.patch.object(pickup.resources, "acquire_resources") as acquire,
                ):
                    if expected:
                        self.assertIsNone(pickup._journaled_orphan_recovery_candidate(
                            fixture["current_request"], fixture["current_binding"]))
                    else:
                        with self.assertRaisesRegex(pickup.BureauPickupError,
                                                    "orphan-recovery-journal-commit-invalid"):
                            pickup._journaled_orphan_recovery_candidate(
                                fixture["current_request"], fixture["current_binding"])
                    release.assert_not_called()
                    acquire.assert_not_called()

    def test_orphan_reconcile_preserves_terminal_release_authority(self):
        fixture = self.orphan_recovery_fixture(keys=[f"repo:{self.root / 'repository'}"])
        intent = fixture["intent"]
        run_dir = fixture["run_dir"]
        registry_root = fixture["stored_request"]["registry_root"]
        request = {
            "run_id": intent["run_id"],
            "expected_registry_binding_sha256": fixture["stored_binding"]["identity"]["binding_sha256"],
            "expected_coordination_sha256": pickup._coordination_cas_sha256(fixture["orphaned"]),
            "expected_lease_sha256": fixture["acquisition"]["acquisition_sha256"],
        }
        registry_checks = 0
        deny_at = 1

        def gate(capability, **kwargs):
            nonlocal registry_checks
            if capability == "bureau_mutation" and kwargs.get("path") == registry_root:
                registry_checks += 1
                if registry_checks >= deny_at:
                    raise PermissionError("historical registry path blocked")

        original = fixture["acquisition"]["leases"][0]
        live = {original["resource_key"]: original}

        def release_effect(owner_id, keys, *, expected_leases):
            return {"owner_id": owner_id, "force": False, "snapshot_guarded": True,
                    "released": [live.pop(key) for key in keys]}

        with (
            mock.patch.object(pickup.operator, "_require_operator_mutation", side_effect=gate),
            mock.patch.object(pickup, "_coordination_status", return_value=fixture["orphaned"]),
            mock.patch.object(pickup.resources, "inspect_resource", side_effect=live.get),
            mock.patch.object(pickup.resources, "release_resources", side_effect=release_effect) as release,
            mock.patch.object(pickup, "_fail_bureau_run") as fail,
        ):
            with self.assertRaisesRegex(PermissionError, "historical registry path blocked"):
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
            self.assertFalse((run_dir / "terminal-readback.json").exists())
            release.assert_not_called()
            fail.assert_not_called()
            registry_checks = 0
            deny_at = 2
            with self.assertRaisesRegex(PermissionError, "historical registry path blocked"):
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
            self.assertTrue((run_dir / "terminal-readback.json").exists())
            self.assertFalse((run_dir / "release-result.json").exists())
            self.assertFalse((run_dir / "orphan-reconcile.json").exists())
            release.assert_not_called()
            fail.assert_not_called()

    def test_orphan_reconcile_and_release_share_recovery_run_lock(self):
        fixture = self.orphan_recovery_fixture(keys=[f"repo:{self.root / 'repository'}"])
        intent = fixture["intent"]
        run_dir = fixture["run_dir"]
        request = {
            "run_id": intent["run_id"],
            "expected_registry_binding_sha256": fixture["stored_binding"]["identity"]["binding_sha256"],
            "expected_coordination_sha256": pickup._coordination_cas_sha256(fixture["orphaned"]),
            "expected_lease_sha256": fixture["acquisition"]["acquisition_sha256"],
        }
        with (
            mock.patch.object(pickup, "_coordination_status", return_value=fixture["orphaned"]),
            mock.patch.object(pickup.resources, "inspect_resource", return_value=None),
            mock.patch.object(pickup.resources, "release_resources") as release,
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
            pickup._own_pr_convergence_attempt_lock(run_dir, operation="orphan-recovery"),
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-reconcile-effect-recovery-required"):
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
            with self.assertRaisesRegex(pickup.BureauPickupError, "terminal-release-effect-recovery-required"):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
            self.assertFalse((run_dir / "terminal-readback.json").exists())
            self.assertFalse((run_dir / "orphan-reconcile.json").exists())
            release.assert_not_called()
            rebind.assert_not_called()

    def test_orphan_recovery_excludes_reconciled_terminal_assignment(self):
        key = f"repo:{self.root / 'repository'}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        run_dir = fixture["run_dir"]
        terminal = fixture["orphaned"]
        request = {
            "run_id": fixture["intent"]["run_id"],
            "expected_registry_binding_sha256": fixture["stored_binding"]["identity"]["binding_sha256"],
            "expected_coordination_sha256": pickup._coordination_cas_sha256(terminal),
            "expected_lease_sha256": fixture["acquisition"]["acquisition_sha256"],
        }
        def select():
            return pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"]
            )
        with (
            mock.patch.object(pickup, "_coordination_status", return_value=terminal),
            mock.patch.object(pickup.resources, "inspect_resource", return_value=None),
            mock.patch.object(pickup.resources, "release_resources") as release,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
        ):
            self.assertIsNotNone(select())
            unknown = run_dir / "orphan-fail-unknown.json"
            pickup._write_bound_json(unknown, {"test": "detached unknown result"})
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "orphan-reconciliation-incomplete"
            ):
                select()
            unknown.unlink()
            outcome = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
            self.assertEqual("reconciled", outcome["status"])
            self.assertIsNone(select())
            original_lease = fixture["acquisition"]["leases"][0]
            with mock.patch.object(
                pickup.resources, "inspect_resource", return_value=original_lease
            ):
                with self.assertRaisesRegex(
                    pickup.BureauPickupError, "orphan-reconciliation-owner-still-live"
                ):
                    select()
            successor = {
                **original_lease, "owner_id": "successor-owner",
                "acquired_at_unix": original_lease["expires_at_unix"] + 1,
                "updated_at_unix": original_lease["expires_at_unix"] + 1,
                "expires_at_unix": original_lease["expires_at_unix"] + 301,
            }
            with mock.patch.object(
                pickup.resources, "inspect_resource", return_value=successor
            ):
                self.assertIsNone(select())
            with mock.patch.object(
                pickup.resources, "inspect_resource",
                return_value={**original_lease, "owner_id": "ambiguous-owner"},
            ):
                with self.assertRaisesRegex(
                    pickup.BureauPickupError, "lease-release-foreign-owner"
                ):
                    select()
            with mock.patch.object(
                pickup, "_coordination_status", return_value=fixture["resumed"]
            ):
                with self.assertRaisesRegex(
                    pickup.BureauPickupError, "orphan-recovery-run-not-eligible"
                ):
                    select()
            receipt_path = run_dir / "orphan-reconcile.json"
            original = receipt_path.read_bytes()
            receipt_path.unlink()
            self.assertIsNone(select())
            terminal_path = run_dir / "terminal-readback.json"
            terminal_bytes = terminal_path.read_bytes()
            terminal_path.unlink()
            with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-reconciliation-incomplete"):
                select()
            terminal_path.write_bytes(terminal_bytes)
            terminal_path.chmod(0o600)
            receipt_path.write_bytes(original)
            receipt_path.chmod(0o600)
            tampered = json.loads(original)
            tampered["expected_lease_sha256"] = "0" * 64
            tampered.pop("receipt_sha256")
            tampered["receipt_sha256"] = pickup._sha256(tampered)
            receipt_path.write_bytes(pickup._canonical_json(tampered))
            with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-reconciliation-binding-drift"):
                select()
            receipt_path.write_bytes(original)
            release_path = run_dir / "release-result.json"
            release_original = release_path.read_bytes()
            release_path.unlink()
            with self.assertRaisesRegex(pickup.BureauPickupError, "release-result-missing"):
                select()
            release_path.write_bytes(release_original)
            release_path.chmod(0o600)
            tampered_release = json.loads(release_original)
            tampered_release["released"] = [original_lease]
            release_path.write_bytes(pickup._canonical_json(tampered_release))
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "orphan-reconciliation-release-drift"
            ):
                select()
            release_path.write_bytes(release_original)
            terminal_path = run_dir / "terminal-readback.json"
            terminal_original = terminal_path.read_bytes()
            terminal_path.write_bytes(pickup._canonical_json({**terminal, "blocking": True}))
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "orphan-reconciliation-terminal-drift"
            ):
                select()
            terminal_path.write_bytes(terminal_original)
            self.assertIsNone(select())
            release.assert_not_called()
            acquire.assert_not_called()
            rebind.assert_not_called()

    def test_orphan_recovery_accepts_snapshot_guarded_terminal_release(self):
        key = f"repo:{self.root / 'repository'}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        terminal = fixture["orphaned"]
        original = fixture["acquisition"]["leases"][0]
        request = {
            "run_id": fixture["intent"]["run_id"],
            "expected_registry_binding_sha256": fixture["stored_binding"]["identity"]["binding_sha256"],
            "expected_coordination_sha256": pickup._coordination_cas_sha256(terminal),
            "expected_lease_sha256": fixture["acquisition"]["acquisition_sha256"],
        }
        live = {key: original}
        def release(owner_id, keys, *, expected_leases):
            self.assertEqual(fixture["intent"]["lease_owner_id"], owner_id)
            self.assertEqual([key], keys)
            self.assertEqual([pickup._lease_snapshot(original)], expected_leases)
            return {"owner_id": owner_id, "force": False, "snapshot_guarded": True,
                    "released": [live.pop(key)]}
        def select():
            return pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"]
            )
        with (
            mock.patch.object(pickup, "_coordination_status", return_value=terminal),
            mock.patch.object(pickup.resources, "inspect_resource", side_effect=lambda key, **_kwargs: live.get(key)),
            mock.patch.object(pickup.resources, "release_resources", side_effect=release) as effect,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            outcome = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
            self.assertEqual("reconciled", outcome["status"])
            self.assertIsNone(select())
            path = fixture["run_dir"] / "release-result.json"
            bad = json.loads(path.read_text())
            bad["snapshot_guarded"] = False
            path.write_bytes(pickup._canonical_json(bad))
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "orphan-reconciliation-release-drift"
            ):
                select()
            effect.assert_called_once()
            acquire.assert_not_called()

    def test_orphan_recovery_accepts_direct_public_terminal_release(self):
        key = f"repo:{self.root / 'repository'}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        terminal = fixture["orphaned"]
        original = fixture["acquisition"]["leases"][0]
        request = {
            "run_id": fixture["intent"]["run_id"],
            "expected_registry_binding_sha256": fixture["stored_binding"]["identity"]["binding_sha256"],
            "expected_coordination_sha256": pickup._coordination_cas_sha256(terminal),
            "expected_lease_sha256": fixture["acquisition"]["acquisition_sha256"],
        }
        live = {key: original}
        def release(owner_id, keys, *, expected_leases):
            self.assertEqual(fixture["intent"]["lease_owner_id"], owner_id)
            self.assertEqual([key], keys)
            self.assertEqual([pickup._lease_snapshot(original)], expected_leases)
            return {"owner_id": owner_id, "force": False, "snapshot_guarded": True,
                    "released": [live.pop(key)]}
        def select():
            return pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"]
            )
        with (
            mock.patch.object(pickup, "_coordination_status", return_value=terminal),
            mock.patch.object(pickup.resources, "inspect_resource", side_effect=lambda key, **_kwargs: live.get(key)),
            mock.patch.object(pickup.resources, "release_resources", side_effect=release) as effect,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            outcome = pickup.grabowski_bureau_pickup_release(fixture["intent"]["run_id"])
            self.assertEqual("released", outcome["status"])
            self.assertFalse((fixture["run_dir"] / "orphan-reconcile.json").exists())
            self.assertIsNone(select())
            path = fixture["run_dir"] / "release-result.json"
            bad = json.loads(path.read_text())
            bad["snapshot_guarded"] = False
            path.write_bytes(pickup._canonical_json(bad))
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "orphan-reconciliation-release-drift"
            ):
                select()
            effect.assert_called_once()
            acquire.assert_not_called()

    def test_orphan_recovery_skips_incomplete_pre_acquisition_journal(self) -> None:
        fixture = self.orphan_recovery_fixture()
        (fixture["run_dir"] / "acquisition.json").unlink()
        with mock.patch.object(pickup, "_coordination_status") as status:
            candidate = pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"]
            )
        self.assertIsNone(candidate)
        status.assert_not_called()

    def test_orphan_recovery_queue_selection_skips_own_pr_precommit_journal(self):
        fixture = self.orphan_recovery_fixture(request_task_id=None)
        run_dir = fixture["run_dir"]
        (run_dir / "commit-result.json").unlink()
        marker = {"task_id": fixture["intent"]["task_id"], "test": "precommit"}
        digest = pickup._write_bound_json(run_dir / pickup.OWN_PR_CONVERGENCE_INTENT_FILE,
                                          marker)
        pickup._write_bound_json(run_dir / pickup.OWN_PR_CONVERGENCE_RESULT_FILE, {
            "intent_sha256": digest, "outcome": "unknown",
        })
        with (
            mock.patch.object(pickup, "_coordination_status") as status,
            mock.patch.object(pickup.resources, "release_resources") as release,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            candidate = pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"],
            )
        self.assertIsNone(candidate)
        status.assert_not_called()
        release.assert_not_called()
        acquire.assert_not_called()

    def test_orphan_recovery_queue_selected_request_uses_journal_intent_task(self,
    ) -> None:
        fixture = self.orphan_recovery_fixture(request_task_id=None)
        with mock.patch.object(
            pickup, "_coordination_status", return_value=fixture["orphaned"]
        ):
            candidate = pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"]
            )
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertIsNone(candidate["stored_request"]["task_id"])
        self.assertEqual(
            fixture["intent"]["task_id"], candidate["intent"]["task_id"]
        )
        self.assertEqual(
            fixture["intent"]["run_id"], candidate["intent"]["run_id"]
        )

    def test_orphan_recovery_skips_terminal_legacy_binding_before_binding_rejection(self,
    ) -> None:
        fixture = self.orphan_recovery_fixture()
        terminal = self.orphan_recovery_coordination(
            fixture["intent"], fixture["journal_identity"], state="cancelled", error=None,
        )
        with (
            mock.patch.object(pickup, "_coordination_status", return_value=terminal),
            mock.patch.object(pickup, "_read_journal_registry_binding") as binding,
        ):
            candidate = pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"]
            )
        self.assertIsNone(candidate)
        binding.assert_not_called()

    def test_orphan_recovery_rejects_recoverable_legacy_binding(self) -> None:
        fixture = self.orphan_recovery_fixture()
        with (
            mock.patch.object(
                pickup, "_coordination_status", return_value=fixture["orphaned"]
            ),
            mock.patch.object(
                pickup,
                "_read_journal_registry_binding",
                return_value={
                    "identity": {"kind": "explicit-registry-binding"},
                    "explicit": True,
                },
            ),
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._journaled_orphan_recovery_candidate(
                fixture["current_request"], fixture["current_binding"]
            )
        self.assertEqual(
            "orphan-recovery-requires-canonical-registry", raised.exception.code
        )

    def test_orphan_recovery_compensates_prior_rebind_when_later_group_fails(self,
    ) -> None:
        repository = self.root / "repository"
        repo_key = f"repo:{repository}"
        bureau_key = pickup.bureau_leases.BUREAU_MERGE_GATE_KEY
        fixture = self.orphan_recovery_fixture(keys=[bureau_key, repo_key])
        originals = {
            item["resource_key"]: item for item in fixture["acquisition"]["leases"]
        }
        expired_bureau = {
            **pickup._lease_snapshot(originals[bureau_key]),
            "purpose": originals[bureau_key]["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        expired_repo = {
            **pickup._lease_snapshot(originals[repo_key]),
            "purpose": originals[repo_key]["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        rebound_bureau = {
            **originals[bureau_key],
            "updated_at_unix": int(time.time()),
            "expires_at_unix": int(time.time()) + 300,
        }
        release_result = {
            "owner_id": fixture["intent"]["lease_owner_id"],
            "released": [rebound_bureau],
            "snapshot_guarded": True,
            "force": False,
        }
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None, None]
            ),
            mock.patch.object(
                pickup,
                "_persisted_resource_lease",
                side_effect=[expired_bureau, expired_repo],
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                side_effect=[
                    {
                        "owner_id": fixture["intent"]["lease_owner_id"],
                        "resource_keys": [bureau_key],
                        "metadata_sha256": originals[bureau_key]["metadata_sha256"],
                        "leases": [rebound_bureau],
                    },
                    RuntimeError("second group CAS failed"),
                ],
            ) as rebind,
            mock.patch.object(
                pickup.resources, "release_resources", return_value=release_result
            ) as release,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
        self.assertEqual("orphan-recovery-lease-effect-failed", raised.exception.code)
        self.assertEqual("released", raised.exception.details["compensation"]["status"])
        self.assertEqual(2, rebind.call_count)
        release.assert_called_once_with(
            fixture["intent"]["lease_owner_id"],
            [bureau_key],
            expected_leases=[pickup._lease_snapshot(rebound_bureau)],
        )
        self.assertEqual(1, len(list(fixture["run_dir"].glob("orphan-lease-effect-*.json"))))
        self.assertTrue(
            len(list(fixture["run_dir"].glob("orphan-lease-compensation-*.json"))) == 1
        )

    def test_orphan_recovery_compensates_rebind_when_final_readback_fails(self) -> None:
        repository = self.root / "repository-readback"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        original = fixture["acquisition"]["leases"][0]
        expired = {
            **pickup._lease_snapshot(original),
            "purpose": original["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        rebound = {
            **original,
            "updated_at_unix": int(time.time()),
            "expires_at_unix": int(time.time()) + 300,
        }
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None, None]
            ),
            mock.patch.object(
                pickup, "_persisted_resource_lease", return_value=expired
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": fixture["intent"]["lease_owner_id"],
                    "resource_keys": [key],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [rebound],
                },
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={
                    "owner_id": fixture["intent"]["lease_owner_id"],
                    "released": [rebound],
                    "snapshot_guarded": True,
                    "force": False,
                },
            ) as release,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._reacquire_orphaned_assignment_leases(
                fixture["intent"],
                fixture["stored_request"],
                fixture["acquisition"],
                fixture["run_dir"],
                allow_expired_rebind=True,
            )
        self.assertEqual("orphan-recovery-lease-effect-failed", raised.exception.code)
        self.assertEqual(
            "orphan-recovery-lease-readback-missing",
            raised.exception.details["cause_code"],
        )
        self.assertEqual("released", raised.exception.details["compensation"]["status"])
        release.assert_called_once_with(
            fixture["intent"]["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(rebound)],
        )

    def test_orphan_recovery_active_run_is_refreshed_after_lease_recovery(self) -> None:
        repository = self.root / "repository"
        key = f"repo:{repository}"
        fixture = self.orphan_recovery_fixture(keys=[key])
        original = fixture["acquisition"]["leases"][0]
        expired = {
            **pickup._lease_snapshot(original),
            "purpose": original["purpose"],
            "expires_at_unix": int(time.time()) - 1,
        }
        rebound = {
            **original,
            "updated_at_unix": int(time.time()),
            "expires_at_unix": int(time.time()) + 300,
        }
        terminal = self.orphan_recovery_coordination(
            fixture["intent"], fixture["journal_identity"], state="cancelled", error=None,
        )
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup,
                "_coordination_status",
                side_effect=[fixture["resumed"], fixture["resumed"], terminal],
            ) as status,
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None]
            ),
            mock.patch.object(
                pickup, "_persisted_resource_lease", return_value=expired
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": fixture["intent"]["lease_owner_id"],
                    "resource_keys": [key],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [rebound],
                },
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={
                    "owner_id": fixture["intent"]["lease_owner_id"],
                    "released": [rebound],
                    "snapshot_guarded": True,
                    "force": False,
                },
            ) as release,
            mock.patch.object(pickup, "_resume_orphaned_run") as resume,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("orphan-recovery-lease-effect-failed", raised.exception.code)
        self.assertEqual(3, status.call_count)
        release.assert_called_once()
        resume.assert_not_called()

    def test_orphan_recovery_retry_reuses_persisted_success_receipt(self) -> None:
        fixture = self.orphan_recovery_fixture()
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup,
                "_coordination_status",
                side_effect=[
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["resumed"],
                    fixture["resumed"],
                    fixture["resumed"],
                    fixture["resumed"],
                ],
            ),
            mock.patch.object(
                pickup,
                "_resume_orphaned_run",
                return_value={"status": "resumed", "run": fixture["resumed"]["run"]},
            ) as resume,
        ):
            first = pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
            receipt_path, = fixture["run_dir"].glob("orphan-recovery-*.json")
            receipt_bytes = receipt_path.read_bytes()
            second = pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual(
            first["orphan_recovery_receipt_sha256"],
            second["orphan_recovery_receipt_sha256"],
        )
        self.assertEqual(
            receipt_bytes, receipt_path.read_bytes()
        )
        resume.assert_called_once()

    def test_orphan_recovery_binds_post_lease_task_revision_into_resume(self) -> None:
        fixture = self.orphan_recovery_fixture()
        revision = pickup._current_registry_revision_proof(
            fixture["current_binding"],
            fixture["intent"],
            coordination_root=fixture["current_request"]["coordination_root"],
        )
        post_revision = {**revision, "test_marker": "post-lease"}
        with (
            mock.patch.object(pickup.bureau, "_git_identity_lines", return_value=[]),
            mock.patch.object(
                pickup,
                "_current_registry_revision_proof",
                side_effect=[revision, revision, post_revision],
            ) as revision_proof,
            mock.patch.object(
                pickup,
                "_coordination_status",
                side_effect=[
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["orphaned"],
                    fixture["resumed"],
                ],
            ),
            mock.patch.object(
                pickup,
                "_resume_orphaned_run",
                return_value={
                    "status": "resumed",
                    "run": fixture["resumed"]["run"],
                },
            ) as resume,
        ):
            result = pickup._recover_orphaned_journal_before_claim(
                fixture["current_request"],
                fixture["current_binding"],
                pickup._sha256(fixture["current_request"]),
            )
        self.assertEqual("resumed-existing-assignment", result["status"])
        self.assertEqual(3, revision_proof.call_count)
        self.assertEqual(post_revision, resume.call_args.kwargs["revision_proof"])
        self.assertEqual(
            fixture["orphaned"]["run"]["updated_at"], resume.call_args.args[2]["updated_at"],
        )

    def test_execute_orphan_recovery_precedes_claim_intent(self) -> None:
        recovered = {
            "schema_version": 1,
            "kind": "grabowski_bureau_pickup",
            "status": "resumed-existing-assignment",
            "run_id": self.intent()["run_id"],
        }
        with (
            mock.patch.object(pickup, "_machine_completion_closeout_latch", return_value=None),
            mock.patch.object(
                pickup, "_recover_orphaned_journal_before_claim", return_value=recovered
            ) as recovery,
            mock.patch.object(pickup, "_claim_intent_or_closeout") as claim,
        ):
            result = pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(recovered, result)
        recovery.assert_called_once()
        claim.assert_not_called()

    def test_canonical_binding_uses_managed_manifest_identity(self) -> None:
        managed, _tracked = self.managed_registry_fixture()
        with (
            mock.patch.object(
                pickup.bureau, "_managed_runtime_binding", return_value=managed
            ),
            mock.patch.object(
                pickup.bureau, "_assert_managed_runtime_unchanged"
            ) as assert_unchanged,
        ):
            binding = REAL_CANONICAL_REGISTRY_BINDING()
        self.assertEqual("canonical-registry-binding", binding["identity"]["kind"])
        self.assertEqual(str(self.registry_root), binding["identity"]["registry_root"])
        self.assertEqual(managed.source_commit, binding["identity"]["source_commit"])
        self.assertEqual(
            managed.registry_tree_sha256,
            binding["identity"]["registry_tree_sha256"],
        )
        self.assertEqual(
            managed.inventory.sha256, binding["identity"]["inventory_sha256"]
        )
        assert_unchanged.assert_called_once_with(managed)

    def test_journal_binding_keeps_deployment_digests_as_provenance(self) -> None:
        binding, managed, _tracked = self.canonical_registry_binding_fixture()
        with mock.patch.object(
            pickup.bureau,
            "_managed_runtime_binding",
            side_effect=AssertionError("journal replay must not read current deployment"),
        ):
            replayed = pickup._registry_binding_from_identity(binding["identity"])
        self.assertIsNone(replayed["managed_runtime"])
        self.assertEqual(
            managed.launcher.sha256, replayed["identity"]["launcher_sha256"]
        )
        self.assertEqual(
            managed.manifest.sha256, replayed["identity"]["manifest_sha256"]
        )

    def test_canonical_registry_tree_drift_fails_before_effect(self) -> None:
        managed, tracked = self.managed_registry_fixture()
        with (
            mock.patch.object(
                pickup.bureau, "_managed_runtime_binding", return_value=managed
            ),
            mock.patch.object(
                pickup.bureau, "_assert_managed_runtime_unchanged"
            ),
        ):
            binding = REAL_CANONICAL_REGISTRY_BINDING()
            tracked.write_text('{"queue":["drift"]}\n', encoding="utf-8")
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "canonical-registry-tree-drift"
            ):
                REAL_ASSERT_REGISTRY_BINDING(binding)

    def test_canonical_manifest_failure_has_stable_fail_closed_code(self) -> None:
        with mock.patch.object(
            pickup.bureau,
            "_managed_runtime_binding",
            side_effect=RuntimeError("deployment-manifest-invalid"),
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "canonical-registry-binding-unavailable",
            ):
                REAL_CANONICAL_REGISTRY_BINDING()

    def test_canonical_manifest_drift_has_stable_fail_closed_code(self) -> None:
        managed = object()
        binding = {
            "identity": self.default_registry_binding["identity"],
            "managed_runtime": managed,
            "explicit": False,
        }
        with mock.patch.object(
            pickup.bureau,
            "_assert_managed_runtime_unchanged",
            side_effect=RuntimeError("deployment-manifest-changed-during-call"),
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "canonical-registry-binding-drift"
            ):
                REAL_ASSERT_REGISTRY_BINDING(binding)

    def test_journal_registry_binding_rejects_digest_tamper(self) -> None:
        run_dir = pickup._run_directory(self.intent()["run_id"])
        tampered = dict(self.default_registry_binding["identity"])
        tampered["registry_root"] = str(self.root)
        pickup._write_bound_json(run_dir / "registry-binding.json", tampered)
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "registry-binding-digest-mismatch"
        ):
            pickup._read_journal_registry_binding(
                run_dir,
                str(self.registry_root),
                expected_sha256=None,
            )

    def test_binding_marker_without_binding_fails_closed(self) -> None:
        run_dir = pickup._run_directory(self.intent()["run_id"])
        request = pickup._normalize_request(self.request())
        pickup._write_bound_json(
            run_dir / "request.json",
            {
                **request,
                "registry_binding_sha256": self.default_registry_binding[
                    "identity"
                ]["binding_sha256"],
            },
        )
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "registry-binding-missing"
        ):
            pickup._root_binding_for_run(self.intent()["run_id"])

    def test_default_root_ignores_dirty_conventional_checkout(self) -> None:
        dirty_checkout = self.root / "dirty-conventional-checkout"
        dirty_checkout.mkdir()
        intent = self.intent()
        with (
            mock.patch.object(pickup.bureau, "BUREAU_ROOT", dirty_checkout),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ) as invoke,
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                side_effect=RuntimeError("stop after root observation"),
            ),
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "lease-acquisition-failed"
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        argv = invoke.call_args.args[0]
        self.assertEqual(
            str(self.registry_root), argv[argv.index("--root") + 1]
        )

    def test_explicit_registry_root_preserves_override(self) -> None:
        explicit = self.root / "explicit-registry"
        explicit.mkdir()
        normalized, binding = pickup._prepare_request(
            self.request(registry_root=str(explicit))
        )
        self.assertEqual(str(explicit), normalized["registry_root"])
        self.assertEqual("explicit-registry-root", binding["identity"]["kind"])

    def test_missing_canonical_manifest_fails_before_bureau_or_lease_effect(self,
    ) -> None:
        with (
            mock.patch.object(
                pickup,
                "_canonical_registry_binding",
                side_effect=pickup.BureauPickupError(
                    "canonical-registry-binding-unavailable"
                ),
            ),
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "canonical-registry-binding-unavailable",
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_not_called()
        acquire.assert_not_called()

    def test_machine_complete_open_task_is_latched_before_any_effect(self) -> None:
        task_path = self.write_machine_complete_task()
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            result = pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_not_called()
        acquire.assert_not_called()
        self.assertFalse(self.coordination_root.exists())
        self.assertFalse(result["effect_started"])
        self.assertFalse(result["retryable"])
        self.assertEqual("closeout-only", result["status"])
        self.assertEqual(
            pickup.bureau._read_regular_file_snapshot(
                task_path, label="test-machine-complete-task"
            ).sha256,
            result["latch"]["task_document_sha256"],
        )
        self.assertEqual(
            "terminalize-or-archive-through-bureau-lifecycle",
            result["latch"]["recommended_next_action"],
        )
        self.assertIn(
            "repeat_connector_probe", result["latch"]["suppressed_effects"]
        )

    def test_implicit_selection_rechecks_closeout_latch_before_effects(self) -> None:
        self.write_machine_complete_task()
        intent = self.intent()
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            mock.patch.object(pickup, "_run_directory") as run_directory,
        ):
            result = pickup.grabowski_bureau_pickup_execute(
                self.request(task_id=None)
            )
        invoke.assert_called_once()
        acquire.assert_not_called()
        run_directory.assert_not_called()
        self.assertEqual("closeout-only", result["status"])
        self.assertFalse(result["effect_started"])
        self.assertEqual(intent["task_id"], result["task_id"])
        self.assertEqual(
            [f"bureau_task:{intent['task_id']}"], result["required_readback"]
        )

    def test_closeout_latch_requires_every_acceptance_result(self) -> None:
        self.write_machine_complete_task(
            acceptance_results={"contract": True, "runtime": False}
        )
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "no-eligible-task"},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-no-eligible-task"
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_called_once()
        acquire.assert_not_called()

    def test_closeout_latch_requires_content_bound_evidence(self) -> None:
        self.write_machine_complete_task(include_bound_evidence=False)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "no-eligible-task"},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-no-eligible-task"
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_called_once()
        acquire.assert_not_called()

    def test_closeout_latch_requires_full_acceptance_coverage(self) -> None:
        task_path = self.write_machine_complete_task()
        task = json.loads(task_path.read_text(encoding="utf-8"))
        task["acceptance"].append({"id": "runtime", "assertion": "done"})
        task_path.write_text(json.dumps(task), encoding="utf-8")
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "no-eligible-task"},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-no-eligible-task"
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_called_once()
        acquire.assert_not_called()

    def test_closeout_latch_rejects_release_label_without_strong_identity(self) -> None:
        task_path = self.write_machine_complete_task()
        task = json.loads(task_path.read_text(encoding="utf-8"))
        completion = task["metadata"]["partial_completion"]["completion"]
        verification = task["metadata"]["verification"]
        completion.pop("runtime_head")
        completion.pop("connector_snapshot_receipt_sha256")
        verification.pop("runtime_head")
        verification.pop("connector_snapshot_receipt_sha256")
        completion["runtime_release"] = "release-v1"
        verification["runtime_release"] = "release-v1"
        task_path.write_text(json.dumps(task), encoding="utf-8")
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "no-eligible-task"},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-no-eligible-task"
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_called_once()
        acquire.assert_not_called()

    def test_closeout_latch_accepts_t129_style_acceptance_binding(self) -> None:
        task_path = self.write_machine_complete_task()
        task = json.loads(task_path.read_text(encoding="utf-8"))
        task["acceptance"] = [
            {"id": "closeout-receipt", "assertion": "bound closeout"}
        ]
        task["metadata"]["partial_completion"]["completion"][
            "acceptance_results"
        ] = {"closeout_receipt_bound": True}
        task_path.write_text(json.dumps(task), encoding="utf-8")
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            result = pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_not_called()
        acquire.assert_not_called()
        self.assertEqual("closeout-only", result["status"])
        self.assertFalse(result["effect_started"])

    def test_closeout_latch_rejects_unrelated_acceptance_result_names(self) -> None:
        self.write_machine_complete_task(acceptance_results={"unrelated": True})
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "no-eligible-task"},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-no-eligible-task"
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_called_once()
        acquire.assert_not_called()

    def test_closeout_latch_identity_changes_with_task_document(self) -> None:
        task_path = self.write_machine_complete_task()
        normalized = pickup._normalize_request(
            {**self.request(), "registry_root": str(self.registry_root)}
        )
        first = pickup._machine_completion_closeout_latch(normalized)
        task = json.loads(task_path.read_text(encoding="utf-8"))
        task["metadata"]["verified_at"] = "2026-08-02T20:35:34Z"
        task["metadata"]["partial_completion"]["completion"]["verified_at"] = (
            "2026-08-02T20:35:34Z"
        )
        task_path.write_text(json.dumps(task), encoding="utf-8")
        second = pickup._machine_completion_closeout_latch(normalized)
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertNotEqual(first["task_document_sha256"], second["task_document_sha256"])
        self.assertNotEqual(first["latch_sha256"], second["latch_sha256"])

    def test_canonical_snapshot_drift_after_intent_precedes_lease_effect(self) -> None:
        intent = self.intent()
        with (
            mock.patch.object(
                pickup,
                "_assert_registry_binding",
                side_effect=[
                    None,
                    pickup.BureauPickupError("canonical-registry-binding-drift"),
                ],
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "canonical-registry-binding-drift"
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        invoke.assert_called_once()
        acquire.assert_not_called()

    def test_relative_registry_root_is_rejected_before_any_effect(self) -> None:
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(ValueError, "registry_root must be absolute"):
                pickup.grabowski_bureau_pickup_execute(
                    self.request(registry_root="relative/bureau")
                )
        invoke.assert_not_called()
        acquire.assert_not_called()

    def test_claim_intent_root_refusal_precedes_lease_acquisition(self) -> None:
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "explicit-registry-root-required"},
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "claim-intent-explicit-registry-root-required",
            ):
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(invoke.call_count, 1)
        acquire.assert_not_called()

    def test_claim_intent_rejection_exposes_structured_runtime_drift(self) -> None:
        payload = {
            "status": "no-eligible-task",
            "detail": json.dumps(
                {
                    "rejected": [
                        {
                            "task_id": "TEST-T001",
                            "reasons": ["state is verified"],
                        }
                    ]
                }
            ),
            "runtime_identity": {
                "compatibility": {
                    "status": "stale",
                    "reason_codes": ["release-registry-identity-mismatch"],
                    "mutation_allowed": False,
                },
                "registry": {
                    "root": "/tmp/bureau",
                    "head": "a" * 40,
                    "origin_main": "a" * 40,
                    "head_equals_origin_main": True,
                    "dirty": False,
                },
                "manifest": {
                    "source_commit": "b" * 40,
                    "canonical_registry": {"source_commit": "b" * 40},
                },
            },
        }
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau", return_value=payload),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-no-eligible-task"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        details = raised.exception.details
        self.assertEqual(
            details["detail"]["rejected"][0]["reasons"], ["state is verified"]
        )
        self.assertEqual(
            details["runtime_identity"]["compatibility"]["reason_codes"],
            ["release-registry-identity-mismatch"],
        )
        self.assertEqual(
            details["runtime_identity"]["manifest"]["source_commit"], "b" * 40
        )
        acquire.assert_not_called()

    def test_claim_intent_defaults_to_operator_approval_without_escalation(self,
    ) -> None:
        normalized = pickup._normalize_request(self.request())
        with mock.patch.object(
            pickup.bureau, "_invoke_bureau", return_value={"status": "claim-intent"}
        ) as invoke:
            pickup._claim_intent(normalized)
        arguments = invoke.call_args.args[0]
        self.assertIn("--approve", arguments)
        self.assertNotIn("--break-glass", arguments)
        self.assertEqual("operator", normalized["approval_level"])

    def test_claim_intent_transports_only_explicit_break_glass(self) -> None:
        normalized = pickup._normalize_request(
            self.request(approval_level="break_glass")
        )
        with mock.patch.object(
            pickup.bureau, "_invoke_bureau", return_value={"status": "claim-intent"}
        ) as invoke:
            pickup._claim_intent(normalized)
        arguments = invoke.call_args.args[0]
        self.assertIn("--break-glass", arguments)
        self.assertNotIn("--approve", arguments)
        self.assertEqual("break_glass", normalized["approval_level"])

    def test_invalid_or_mixed_approval_shape_is_rejected_before_effect(self) -> None:
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                ValueError, "approval_level must be operator or break_glass"
            ):
                pickup.grabowski_bureau_pickup_execute(
                    self.request(approval_level="automatic")
                )
            with self.assertRaisesRegex(ValueError, "unsupported request fields"):
                pickup.grabowski_bureau_pickup_execute(
                    {
                        **self.request(approval_level="operator"),
                        "break_glass": True,
                    }
                )
        invoke.assert_not_called()
        acquire.assert_not_called()

    def test_claim_intent_approval_rejection_preserves_required_level(self) -> None:
        payload = {
            "schema_version": 1,
            "kind": "bureau_approval_required",
            "status": "approval-required",
            "code": "approval-required",
            "approval": {
                "action_class": "runtime_mutation",
                "action_classes": ["runtime_mutation"],
                "required": True,
                "required_level": "break_glass",
                "allowed": False,
                "reason": (
                    "approval level operator is not accepted for required break_glass"
                ),
                "evidence": {
                    "schema_version": 1,
                    "approved": True,
                    "level": "operator",
                    "scope": ["runtime_mutation"],
                },
            },
            "effect_started": False,
            "retryable": False,
            "ambiguity": False,
            "required_readback": [],
        }
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau", return_value=payload),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-approval-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())

        approval = raised.exception.details["approval"]
        self.assertEqual(approval["action_classes"], ["runtime_mutation"])
        self.assertEqual(approval["required_level"], "break_glass")
        self.assertEqual(approval["evidence"]["level"], "operator")
        acquire.assert_not_called()


    def test_claim_intent_adapter_failure_preserves_retry_contract(self) -> None:
        for code, retryable in (
            ("bureau-runtime-timeout", True),
            ("bureau-runtime-drift", False),
        ):
            with self.subTest(code=code):
                payload = {
                    "schema_version": 1,
                    "kind": "grabowski_bureau_intake_adapter_failure",
                    "code": code,
                    "effect_started": False,
                    "retryable": retryable,
                    "ambiguity": False,
                    "required_readback": [],
                    "details": {"error_type": "RuntimeError"},
                }
                with (
                    mock.patch.object(
                        pickup.bureau, "_invoke_bureau", return_value=payload
                    ),
                    mock.patch.object(
                        pickup.resources, "acquire_resources"
                    ) as acquire,
                ):
                    with self.assertRaisesRegex(
                        pickup.BureauPickupError, f"claim-intent-{code}"
                    ) as raised:
                        pickup.grabowski_bureau_pickup_execute(self.request())
                self.assertEqual(
                    raised.exception.details["adapter_failure"],
                    {
                        "schema_version": 1,
                        "effect_started": False,
                        "retryable": retryable,
                        "ambiguity": False,
                        "required_readback": [],
                        "details": {"error_type": "RuntimeError"},
                    },
                )
                acquire.assert_not_called()

    def test_claim_intent_rejection_bounds_oversized_values(self) -> None:
        oversized = "x" * (pickup.MAX_CLAIM_REJECTION_VALUE_BYTES + 1)
        rejection = pickup._claim_intent_rejection(
            {
                "status": "no-eligible-task",
                "code": oversized,
                "detail": oversized,
                "kind": "grabowski_bureau_intake_adapter_failure",
                "details": {"message": oversized},
            }
        )

        self.assertEqual(rejection.code, "claim-intent-not-ready")
        for key in ("source_code", "detail", "adapter_failure"):
            summary = rejection.details[key]
            self.assertTrue(summary["raw_omitted"])
            self.assertGreater(
                summary["size_bytes"], pickup.MAX_CLAIM_REJECTION_VALUE_BYTES
            )
            self.assertRegex(summary["sha256"], r"^[0-9a-f]{64}$")
        self.assertNotIn(oversized, json.dumps(rejection.details))

    def test_self_scoped_repository_keys_skip_scope_manifest_without_workspace(self,
    ) -> None:
        repository = self.root / "repository"
        repository.mkdir()
        (repository / ".git").mkdir()

        for index, suffix in enumerate(("branch:topic", "operation:deploy", "tag:release-v1"), start=1):
            with self.subTest(suffix=suffix):
                key = f"repo:{repository}:{suffix}"
                intent = self.intent([key])
                intent["run_id"] = f"BUR-RUN-20260724T12000{index}Z-0123456789"
                intent["lease_owner_id"] = f"bureau-run:{intent['run_id']}"
                request = pickup._normalize_request(
                    self.request(create_workspace=False)
                )
                lease = self.lease(key, intent["lease_owner_id"])
                run_dir = pickup._run_directory(intent["run_id"])
                with mock.patch.object(
                    pickup.resources,
                    "acquire_resources",
                    return_value={
                        "owner_id": intent["lease_owner_id"],
                        "leases": [lease],
                    },
                ) as acquire:
                    pickup._acquire_groups(intent, request, run_dir)

                metadata = acquire.call_args.kwargs["metadata"]
                self.assertNotIn("scope_manifest", metadata)
                self.assertNotIn("scope_manifest_complete", metadata)
                self.assertEqual([key], acquire.call_args.args[1])

    def test_broad_repository_scope_manifest_is_preserved_without_workspace(self,
    ) -> None:
        repository = self.root / "repository"
        key = f"repo:{repository}"
        intent = self.intent([key])
        scope = {
            "schema_version": 1,
            "repository": str(repository),
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-branch",
            "worktree": str(repository),
            "effects": ["write"],
            "paths": [str(repository)],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        request = pickup._normalize_request(
            self.request(
                create_workspace=False,
                repository_scope_manifests={key: scope},
            )
        )
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir = pickup._run_directory(intent["run_id"])
        with mock.patch.object(
            pickup.resources,
            "acquire_resources",
            return_value={
                "owner_id": intent["lease_owner_id"],
                "leases": [lease],
            },
        ) as acquire:
            pickup._acquire_groups(intent, request, run_dir)

        metadata = acquire.call_args.kwargs["metadata"]
        self.assertTrue(metadata["scope_manifest_complete"])
        self.assertEqual(str(repository), metadata["scope_manifest"]["repository"])

    def test_repository_scope_is_derived_from_bound_workspace(self) -> None:
        key = "repo:/tmp/repository"
        intent = self.intent([key])
        intent["workspace"] = {
            "repository": "/tmp/repository",
            "source_head_at_intent": "a" * 40,
            "workspace_branch": "bureau/test-t001/0123456789",
            "workspace_path": "/tmp/worktrees/BUR-RUN-20260724T120000Z-0123456789",
        }

        groups = pickup._acquisition_groups(
            intent,
            pickup._normalize_request(self.request()),
        )

        self.assertEqual(1, len(groups))
        scope = groups[0]["metadata"]["scope_manifest"]
        self.assertTrue(groups[0]["metadata"]["scope_manifest_complete"])
        self.assertEqual("/tmp/repository", scope["repository"])
        self.assertEqual(intent["task_id"], scope["task_id"])
        self.assertEqual("a" * 40, scope["base_head"])
        self.assertEqual("a" * 40, scope["head"])
        self.assertEqual(intent["workspace"]["workspace_branch"], scope["branch"])
        self.assertEqual(intent["workspace"]["workspace_path"], scope["worktree"])
        self.assertEqual(["/tmp/repository"], scope["paths"])
        self.assertEqual(["write"], scope["effects"])

    def read_scope_fixture(self, *, mode="read", isolation="none", duplicate=False):
        repository = self.root / "read-repository"
        repository.mkdir()

        def git(*args):
            env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": os.devnull}
            return subprocess.check_output(
                ["git", "-C", str(repository), *args],
                stderr=subprocess.STDOUT, env=env,
            ).decode().strip()

        git("init", "-b", "main")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.invalid")
        git("commit", "--allow-empty", "-m", "initial")
        head = git("rev-parse", "HEAD")
        key = f"repo:{repository}"
        intent = self.intent([key])
        resource = {
            "id": "repo.read-repository", "type": "git-repository",
            "path": str(repository), "grabowski_key": key,
        }
        directory = self.registry_root / "registry" / "resources"
        directory.mkdir(parents=True)
        (directory / "repo.json").write_text(json.dumps(resource))
        claim = {"resource": resource["id"], "mode": mode}
        if isolation is not ...:
            claim["isolation"] = isolation
        task = {
            "id": intent["task_id"], "state": "ready", "schema_version": 1,
            "claims": [claim, dict(claim)] if duplicate else [claim],
        }
        intent["task_sha256"] = pickup._task_spec_revision_sha256(task)
        self.coordination_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with sqlite3.connect(self.coordination_root / "bureau.sqlite3") as connection:
            connection.executescript(
                """
                CREATE TABLE task_specs(
                    task_id TEXT PRIMARY KEY, current_revision INTEGER,
                    spec_sha256 TEXT
                );
                CREATE TABLE task_spec_revisions(
                    task_id TEXT, revision INTEGER, parent_revision INTEGER,
                    spec_sha256 TEXT, spec_json TEXT
                );
                """
            )
            digest = pickup._sha256(task)
            connection.execute(
                "INSERT INTO task_specs VALUES(?,?,?)",
                (task["id"], 1, digest),
            )
            connection.execute(
                "INSERT INTO task_spec_revisions VALUES(?,?,?,?,?)",
                (task["id"], 1, None, digest, json.dumps(task)),
            )
        return intent, key, head, resource, directory, git

    def _intent_projection_pair(self, intent):
        truth = {"status": "healthy", "execution_blocked": False, "findings": []}
        intent["runtime_truth_sha256"] = pickup._sha256(truth)
        mutation = {"schema_version": 1, "attempt": 1,
                    "expected_task_revision": 1, "expected_task_state": "ready"}
        supply = {"task_eligible": True, "approval_bound": True,
                  "lease_required": True, "required_resource_keys": intent["required_resource_keys"],
                  "workspace_planned": False, "workspace": None, "attempt": 1,
                  "expected_task_revision": 1, "expected_task_state": "ready",
                  "open_pr_scope": {"requires_evidence": False, "reservations": [],
                                    "assessment_sha256": "a" * 64},
                  "open_pr_scope_resource_mode": "task-default"}
        first = {"status": "claim-intent", "intent": intent,
                 "mutation_contract": mutation,
                 "claim_commit_handoff": {"run_id": intent["run_id"],
                                          "claim_intent_sha256": intent["intent_sha256"],
                                          "mutation_contract": mutation},
                 "idempotent_replay": False, "ready_supply": supply,
                 "runtime_truth": truth, "runtime_identity": {"registry": "exact"}}
        replay = json.loads(json.dumps(first))
        replay["idempotent_replay"] = True
        replay["runtime_truth"] = {"status": "issuance-replay",
                                  "runtime_truth_sha256": intent["runtime_truth_sha256"]}
        replay["ready_supply"]["open_pr_scope"] = {"requires_evidence": False, "reservations": []}
        return first, replay

    def _pinned_intent(self):
        intent = self.intent()
        payload, _ = self._intent_projection_pair(intent)
        expected = {
            "expected_task_revision": 1, "attempt": 1,
            "expected_task_spec_sha256": "a" * 64, "expected_task_state": "ready",
        }
        request = self.request(expected_claim=expected)
        normalized = pickup._normalize_request(request)
        key = pickup._claim_key(request)
        payload["mutation_contract"].update(
            expected, idempotency_key=key,
            request_sha256=pickup._bureau_request_digest(normalized),
        )
        handoff = payload["claim_commit_handoff"]
        keys = intent["required_resource_keys"]
        handoff.update(schema_version=1, commit_operation="claim-commit", task_id=intent["task_id"],
                       lease_owner_id=intent["lease_owner_id"], required_resource_keys=keys,
                       lease_binding_required=bool(keys),
                       required_lease_metadata={"task_id": intent["task_id"], "run_id": intent["run_id"],
                           "claim_intent_sha256": intent["intent_sha256"]} if keys else None,
                       claim_intent_readback={"operation": "claim-intent-readback", "idempotency_key": key},
                       mutation_contract=dict(payload["mutation_contract"]))
        return payload, request

    def _not_issued(self, request, renewal=0):
        return {"schema_version": 1, "idempotency_key": pickup._claim_key(request, renewal),
                "status": "not-issued", "safe_to_retry_same_key": True}

    def test_pinned_orphan_discovery_reads_incomplete_journal_before_replay(self):
        _, request = self._pinned_intent()
        f = self.orphan_recovery_fixture(pin=request["expected_claim"])
        (f["run_dir"] / "acquisition.json").unlink()
        for attempt in (1, 2):
            current = {**f["current_request"], "expected_claim": {**request["expected_claim"], "attempt": attempt}}
            self.assertIsNone(pickup._journaled_orphan_recovery_candidate(current, f["current_binding"]))

    def test_pinned_interactive_recovery_never_creates_a_claim(self):
        _, request = self._pinned_intent()
        pin = {**request["expected_claim"], "attempt": 3}
        f = self.orphan_recovery_fixture(pin=pin, keys=[f"repo:{self.root / 'repository'}"])
        status = f["orphaned"]
        status["lease"] = {"status": "terminal-released-or-expired"}
        rid = f["intent"]["run_id"]
        digest = pickup._coordination_cas_sha256(status)
        normalized = f["current_request"]
        binding = {**f["current_binding"], "explicit": False}
        with (
            mock.patch.object(pickup, "_prepare_request", side_effect=lambda r: (r, binding)),
            mock.patch.object(pickup.operator, "_require_operator_mutation"),
            mock.patch.object(pickup, "_own_pr_convergence_pending_guard"),
            mock.patch.object(pickup, "_coordination_status", return_value=status),
            mock.patch.object(pickup, "_claim_intent_or_closeout") as claim,
            mock.patch.object(pickup, "_recover_selected_orphan", return_value="resumed") as recover,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "readback-required"):
                pickup._recover_orphaned_journal_before_claim(normalized, binding, "b" * 64)
            for change, expected in (
                ({}, "0" * 64), ({"worker_id": "foreign"}, digest),
                ({"expected_claim": {**pin, "attempt": 4}}, digest),
                ({"approval_source": "changed"}, digest),
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "readback-required"):
                    pickup.resume_interactive_orphan(
                        {**normalized, **change}, run_id=rid, expected_coordination_sha256=expected,
                    )
            recover.assert_not_called()
            self.assertEqual("resumed", pickup.resume_interactive_orphan(
                normalized, run_id=rid, expected_coordination_sha256=digest,
            ))
            recover.assert_called_once()
            self.assertEqual(rid, recover.call_args.args[-1]["intent"]["run_id"])
            claim.assert_not_called()

    def test_pinned_orphan_revision_checked_before_any_effect_and_again_at_commit(self):
        _, request = self._pinned_intent()
        pin = {**request["expected_claim"], "attempt": 3}
        f = self.orphan_recovery_fixture(pin=pin, keys=[f"repo:{self.root / 'repository'}"])
        status = f["orphaned"]
        status["lease"] = {"status": "terminal-released-or-expired"}
        rid = f["intent"]["run_id"]
        digest = pickup._coordination_cas_sha256(status)
        normalized = f["current_request"]
        binding = {**f["current_binding"], "explicit": False}
        authority = {"revision": 1, "spec_sha256": pin["expected_task_spec_sha256"]}
        proof = {"task_authority": authority, "task_state": "ready"}

        def resume():
            return pickup.resume_interactive_orphan(
                normalized, run_id=rid, expected_coordination_sha256=digest,
            )

        def preview(_request, _binding, _candidate, _revision, guard, _observe):
            self.assertEqual(status["run"], guard())
            raise RuntimeError("verified preview reached")

        with (
            mock.patch.object(pickup, "_prepare_request", return_value=(normalized, binding)),
            mock.patch.object(pickup.operator, "_require_operator_mutation"),
            mock.patch.object(pickup, "_own_pr_convergence_pending_guard"),
            mock.patch.object(pickup, "_coordination_status", return_value=status),
            mock.patch.object(pickup, "_persisted_resource_lease", return_value=None),
            mock.patch.object(pickup, "_registry_successor_proof", return_value={}),
            mock.patch.object(pickup, "_current_registry_revision_proof") as read,
            mock.patch.object(pickup, "_ensure_registry_binding_recovery_receipt") as receipt,
            mock.patch.object(pickup, "_resume_same_scope", side_effect=preview) as effect,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
        ):
            for changed in (
                {"task_authority": {**authority, "revision": 2}},
                {"task_authority": {**authority, "spec_sha256": "c" * 64}},
                {"task_state": "blocked"}, {"file_successor": {"revision": 2}},
            ):
                read.return_value = {**proof, **changed}
                with self.assertRaisesRegex(pickup.BureauPickupError, "pinned-orphan-task-revision-drift"):
                    resume()
            receipt.assert_not_called()
            effect.assert_not_called()
            read.side_effect = [proof, {**proof, "task_state": "blocked"}, proof, proof]
            with self.assertRaisesRegex(pickup.BureauPickupError, "orphan-recovery-task-drift"):
                resume()
            with self.assertRaisesRegex(RuntimeError, "verified preview reached"):
                resume()
            acquire.assert_not_called()
            invoke.assert_not_called()

    def test_pinned_predecessor_requires_readback_across_attempts(self):
        _, request = self._pinned_intent()
        f = self.orphan_recovery_fixture()
        current = {**f["current_request"], "expected_claim": {**request["expected_claim"], "attempt": 2}}
        with mock.patch.object(pickup, "_coordination_status", return_value=f["orphaned"]):
            with self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-readback-required"):
                pickup._recover_orphaned_journal_before_claim(current, f["current_binding"], "a" * 64)

    def test_pinned_takeover_checks_queue_journal_even_after_worker_change(self):
        _, req = self._pinned_intent()
        f = self.orphan_recovery_fixture(request_task_id=None)
        successor = {**f["current_request"], "task_id": f["intent"]["task_id"],
                     "expected_claim": {**req["expected_claim"], "attempt": 2},
                     "worker_id": "replacement", "lease_ttl_seconds": 720}
        for result in (f["orphaned"], f["resumed"], {}, {"run": {"state": "failed"}}):
            with mock.patch.object(pickup, "_coordination_status", return_value=result) as read:
                with self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-readback-required"):
                    pickup._recover_orphaned_journal_before_claim(successor, f["current_binding"], "b" * 64)
                read.assert_called_once()

    def test_pinned_lost_commit_reads_status_before_any_new_pickup(self):
        _, req = self._pinned_intent()
        f = self.orphan_recovery_fixture()
        (f["run_dir"] / "commit-result.json").unlink()
        successor = {**f["current_request"], "expected_claim": req["expected_claim"], "worker_id": "api"}
        with mock.patch.object(pickup, "_coordination_status", return_value=f["resumed"]) as read:
            with self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-readback-required"):
                pickup._recover_orphaned_journal_before_claim(successor, f["current_binding"], "b" * 64)
            read.assert_called_once()

    def test_pinned_reissue_only_with_exact_native_expiry(self):
        payload, req = self._pinned_intent()
        req = pickup._normalize_request(req)
        old = pickup._claim_key(req)
        self.assertNotEqual(old, pickup._claim_key({**req, "expected_claim": {**req["expected_claim"], "attempt": 2}}))
        self.assertEqual(old, pickup._claim_key({**req, "worker_id": "other"}))
        expired = {**payload, **self._not_issued(req), "status": "issued-uncommitted",
                   "expired": True, "next_action": "issue-new-intent-with-new-explicit-idempotency-key"}
        with mock.patch.object(pickup.bureau, "_invoke_bureau", side_effect=[
            expired, self._not_issued(req, 1), {"status": "unknown"},
        ]) as invoke:
            pickup._claim_intent(req)
            new = pickup._claim_key(req, 1)
            self.assertEqual(["--idempotency-key", new], invoke.call_args.args[0][-2:])
            self.assertTrue(invoke.call_args.kwargs["mutation"])
            self.assertEqual([f"claim-intent-readback:{new}"], invoke.call_args.kwargs["required_readback"])
        for bad in ({}, {"status": "run-observed"}, {"idempotency_key": "wrong"}, {"next_action": "wait"}):
            result = {**expired, **bad} if bad else {}
            with mock.patch.object(pickup.bureau, "_invoke_bureau", return_value=result) as invoke:
                with self.assertRaises(pickup.BureauPickupError):
                    pickup._claim_intent(req)
                invoke.assert_called_once()

    def test_pinned_contract_requires_both_copies_and_native_lease_handoff(self):
        for field in ("claim_intent_readback", "lease_binding_required", "required_lease_metadata",
                      "mutation_contract", "schema_version", "request_sha256", "idempotency_key"):
            payload, request = self._pinned_intent()
            if field in ("request_sha256", "idempotency_key"):
                for parent in (payload, payload["claim_commit_handoff"]):
                    parent["mutation_contract"][field] = "d" * 64
            else:
                payload["claim_commit_handoff"][field] = "wrong"
            with self.subTest(field=field), self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-mismatch"):
                pickup._validate_intent_result(payload, pickup._normalize_request(request))

    def test_expected_claim_strict_shape_and_no_legacy_digest_change(self):
        _, request = self._pinned_intent()
        self.assertNotIn("expected_claim", pickup._normalize_request(self.request()))
        for value in (None, {}, {"unrecognized": True}, {"attempt": True},
                      {"attempt": 0}, {"expected_task_revision": "1"},
                      {"expected_task_state": "verified"}, {"expected_task_spec_sha256": "x"}):
            bad = None if value is None else {**request["expected_claim"], **value}
            if value == {}:
                bad = {}
            with self.subTest(value=value), self.assertRaises(ValueError):
                pickup._normalize_request(self.request(expected_claim=bad))
        with self.assertRaises(ValueError):
            pickup._normalize_request({**request, "task_id": None})

    def test_expected_claim_exact_and_replayed_intent(self):
        payload, request = self._pinned_intent()
        normalized = pickup._normalize_request(request)
        for replay in (False, True):
            payload["idempotent_replay"] = replay
            self.assertEqual(pickup._validate_intent_result(payload, normalized),
                             (payload["intent"], False))
        payload["claim_commit_handoff"]["run_id"] = "wrong"
        with self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-mismatch"):
            pickup._validate_intent_result(payload, normalized)

    def test_expected_claim_drift_rejected_before_new_lease_or_commit(self):
        for field, drift in (("expected_task_revision", 2), ("attempt", True),
                             ("attempt", 2), ("expected_task_state", "blocked"),
                             ("expected_task_spec_sha256", "b" * 64)):
            payload, request = self._pinned_intent()
            payload["mutation_contract"][field] = drift
            with (
                self.subTest(field=field, drift=drift),
                mock.patch.object(pickup.bureau, "_invoke_bureau",
                                  side_effect=[self._not_issued(request), payload]) as invoke,
                mock.patch.object(pickup, "_acquire_groups") as acquire,
                mock.patch.object(pickup, "_journaled_existing_assignment_after_claim_rejection") as replay,
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-mismatch"):
                    pickup.grabowski_bureau_pickup_execute(request)
                acquire.assert_not_called()
                replay.assert_not_called()
                self.assertEqual(2, invoke.call_count)

    def test_expected_claim_does_not_resume_other_runs(self):
        payload, request = self._pinned_intent()
        intent = payload["intent"]
        with self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-readback-required"):
            pickup._validate_intent_result(
                {"status": "existing-assignment", "envelope": {"claim_intent": intent}}, request
            )
        with (
            mock.patch.object(pickup, "_journaled_orphan_recovery_candidate",
                              return_value={"intent": intent}),
            mock.patch.object(pickup, "_recover_selected_orphan") as recover,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "expected-claim-readback-required"):
                pickup._recover_orphaned_journal_before_claim(request, {}, "a" * 64)
            recover.assert_not_called()

    def test_uncommitted_intent_projection_replay_resumes_exact_read_scope(self):
        intent, key, head, _, _, _ = self.read_scope_fixture(isolation=...)
        first, replay = self._intent_projection_pair(intent)
        request = self.request(create_workspace=False)
        lease = self.lease(key, intent["lease_owner_id"])
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau", side_effect=[
                first, replay, {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                self.coordinated_status(intent),
            ]) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources",
                return_value={"owner_id": intent["lease_owner_id"], "leases": [lease]}) as acquire,
        ):
            with mock.patch.object(pickup, "_acquire_groups",
                    side_effect=RuntimeError("interrupted before acquisition")):
                with self.assertRaisesRegex(RuntimeError, "interrupted before acquisition"):
                    pickup.grabowski_bureau_pickup_execute(request)
            acquire.assert_not_called()
            run_dir = pickup._run_directory(intent["run_id"])
            original = (run_dir / "intent-result.json").read_bytes()
            self.assertEqual(pickup._canonical_json(first), original)
            self.assertFalse((run_dir / "acquisition.json").exists())
            result = pickup.grabowski_bureau_pickup_execute(request)
            self.assertEqual("claimed", result["status"])
            self.assertEqual(original, (run_dir / "intent-result.json").read_bytes())
            self.assertEqual(intent["run_id"], result["run_id"])
            acquire.assert_called_once()
            self.assertEqual(["read"], acquire.call_args.kwargs["metadata"]["scope_manifest"]["effects"])
            self.assertEqual(head, acquire.call_args.kwargs["metadata"]["scope_manifest"]["head"])
            self.assertEqual(4, invoke.call_count)

    def test_intent_projection_replay_rejects_stable_binding_drift(self):
        intent = self.intent()
        first, replay = self._intent_projection_pair(intent)
        path = pickup._run_directory(intent["run_id"]) / "intent-result.json"
        pickup._write_bound_json(path, first)
        original = path.read_bytes()
        mutations = [
            (("intent", "task_sha256"), "9" * 64),
            (("mutation_contract", "expected_task_revision"), 2),
            (("claim_commit_handoff", "run_id"), "another-run"),
            (("ready_supply", "required_resource_keys"), ["path:/tmp/another"]),
            (("runtime_identity", "registry"), "changed"),
            (("runtime_truth", "runtime_truth_sha256"), "9" * 64),
            (("ready_supply", "open_pr_scope"), {"requires_evidence": True}),
            (("idempotent_replay",), False),
            (("unknown_authority",), True),
        ]
        for keys, value in mutations:
            with self.subTest(keys=keys):
                changed = json.loads(json.dumps(replay))
                cursor = changed
                for key in keys[:-1]:
                    cursor = cursor[key]
                cursor[keys[-1]] = value
                with self.assertRaisesRegex(pickup.BureauPickupError, "pickup-artifact-conflict"):
                    pickup._write_claim_intent_result(path, changed)
                self.assertEqual(original, path.read_bytes())
        pickup._write_claim_intent_result(path, replay)
        self.assertEqual(original, path.read_bytes())

    def test_intent_projection_replay_rejects_changed_first_truth(self):
        intent = self.intent()
        first, replay = self._intent_projection_pair(intent)
        first["runtime_truth"]["execution_blocked"] = True
        path = pickup._run_directory(intent["run_id"]) / "intent-result.json"
        pickup._write_bound_json(path, first)
        original = path.read_bytes()
        with self.assertRaisesRegex(pickup.BureauPickupError, "pickup-artifact-conflict"):
            pickup._write_claim_intent_result(path, replay)
        self.assertEqual(original, path.read_bytes())

    def test_no_workspace_read_scope_pickup_freezes_server_derived_manifest(self):
        intent, key, head, _, _, git = self.read_scope_fixture()
        request = self.request(create_workspace=False)
        lease = self.lease(key, intent["lease_owner_id"])
        existing = {
            "status": "existing-assignment",
            "envelope": {"claim_intent": intent},
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    self.coordinated_status(intent),
                    existing, self.coordinated_status(intent),
                ],
            ),
            mock.patch.object(
                pickup.resources, "acquire_resources",
                return_value={"owner_id": intent["lease_owner_id"], "leases": [lease]},
            ) as acquire,
        ):
            claimed = pickup.grabowski_bureau_pickup_execute(request)
            run_dir = pickup.STATE_ROOT / "runs" / intent["run_id"]
            acquisition = pickup._read_bound_json(
                run_dir / "acquisition.json", label="acquisition"
            )
            pickup._validate_acquisition(acquisition)
            scope = acquisition["derived_repository_scopes"][key]
            self.assertEqual(["read"], scope["effects"])
            self.assertEqual(head, scope["head"])
            self.assertEqual(head, scope["base_head"])
            self.assertEqual("main", scope["branch"])
            self.assertEqual(key.removeprefix("repo:"), scope["worktree"])
            self.assertEqual(scope, acquire.call_args.kwargs["metadata"]["scope_manifest"])
            # No caller manifest was synthesized into the request identity.
            stored = pickup._read_bound_json(run_dir / "request.json", label="request")
            self.assertEqual({}, stored["repository_scope_manifests"])
            git("commit", "--allow-empty", "-m", "new head")
            with mock.patch.object(
                pickup, "_derive_read_repository_scopes",
                side_effect=AssertionError("replay must not derive a new scope"),
            ):
                replay = pickup.grabowski_bureau_pickup_execute(request)
                groups = pickup._acquisition_groups(
                    intent, pickup._normalize_request(request),
                    derived_repository_scopes=acquisition["derived_repository_scopes"],
                )
            self.assertEqual(scope, groups[0]["metadata"]["scope_manifest"])
            self.assertEqual("claimed", claimed["status"])
            self.assertEqual("existing-assignment", replay["status"])
            acquire.assert_called_once()

    def test_read_scope_internal_acquire_fallback_is_consistent(self):
        intent, key, head, _, _, _ = self.read_scope_fixture()
        request = pickup._normalize_request(self.request(create_workspace=False))
        with mock.patch.object(
            pickup.resources, "acquire_resources",
            return_value={"owner_id": intent["lease_owner_id"],
                          "leases": [self.lease(key, intent["lease_owner_id"])]},
        ) as acquire:
            result = pickup._acquire_groups(
                intent, request, pickup._run_directory(intent["run_id"])
            )
        scope = result["derived_repository_scopes"][key]
        self.assertEqual(["read"], scope["effects"])
        self.assertEqual(head, scope["head"])
        self.assertEqual(scope, acquire.call_args.kwargs["metadata"]["scope_manifest"])

    def test_read_scope_mixed_explicit_and_implicit_with_default_workspace_request(self):
        intent, key, _, _, _, _ = self.read_scope_fixture()
        request = pickup._normalize_request(self.request())
        scope = pickup._derive_read_repository_scopes(intent, request)[key]
        other = str(self.root / "explicit-repository")
        explicit_key = f"repo:{other}"
        explicit = {**scope, "repository": other, "worktree": other,
                    "paths": [other], "effects": ["write"]}
        intent["required_resource_keys"] = sorted([key, explicit_key])
        request = pickup._normalize_request(self.request(
            repository_scope_manifests={explicit_key: explicit}
        ))
        groups = pickup._preflight_acquisition_groups(intent, request)
        by_key = {group["name"]: group for group in groups}
        self.assertEqual(scope, by_key[key]["metadata"]["scope_manifest"])
        self.assertTrue(by_key[key]["derived_repository_scope"])
        self.assertEqual(explicit, by_key[explicit_key]["metadata"]["scope_manifest"])
        self.assertNotIn("derived_repository_scope", by_key[explicit_key])
        for bad in ({explicit_key: explicit}, {"repo:/tmp/not-required": scope}):
            with self.subTest(keys=list(bad)):
                with self.assertRaisesRegex(
                    pickup.BureauPickupError, "derived-read-repository-scope-binding-invalid"
                ):
                    pickup._acquisition_groups(
                        intent, request, derived_repository_scopes=bad
                    )

    def test_read_scope_write_rejection_through_execute_preserves_error_and_no_effect(self):
        intent, _, _, _, _, _ = self.read_scope_fixture(mode="write")
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            self.assertRaisesRegex(
                pickup.BureauPickupError, "repository-scope-required"
            ) as raised,
        ):
            pickup.grabowski_bureau_pickup_execute(self.request(create_workspace=False))
        self.assertEqual(
            "unambiguous-read-claim-required", raised.exception.details["reason"]
        )
        self.assertFalse(raised.exception.details["effect_started"])
        self.assertFalse((pickup.STATE_ROOT / "runs" / intent["run_id"] / "request.json").exists())
        acquire.assert_not_called()

    def test_read_scope_branch_only_drift_and_live_orphan_resume(self):
        intent, key, head, _, _, git = self.read_scope_fixture()
        request = pickup._normalize_request(self.request(create_workspace=False))
        scope = pickup._derive_read_repository_scopes(intent, request)[key]
        git("checkout", "-b", "other")
        self.assertEqual(head, git("rev-parse", "HEAD"))
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "read-repository-scope-identity-drift"
        ):
            pickup._verify_derived_read_scope_identities({key: scope})
        lease = {
            **self.lease(key, intent["lease_owner_id"]),
            "purpose": f"Bureau coordinated pickup {intent['run_id']} group {key}",
        }
        acquisition = {"leases": [lease], "derived_repository_scopes": {key: scope}}
        with (
            mock.patch.object(pickup.resources, "inspect_resource", return_value=lease),
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
        ):
            pickup._reacquire_orphaned_assignment_leases(
                intent, request, acquisition, pickup._run_directory(intent["run_id"])
            )
        rebind.assert_not_called()

    def test_read_scope_task_revision_drift_between_preflight_and_acquire(self):
        intent, _, _, _, _, _ = self.read_scope_fixture()
        request = pickup._normalize_request(self.request(create_workspace=False))
        groups = pickup._preflight_acquisition_groups(intent, request)
        with sqlite3.connect(self.coordination_root / "bureau.sqlite3") as connection:
            raw = connection.execute(
                "SELECT spec_json FROM task_spec_revisions WHERE task_id=?", (intent["task_id"],)
            ).fetchone()[0]
            changed = json.loads(raw)
            changed["claims"][0]["mode"] = "write"
            digest = pickup._sha256(changed)
            connection.execute(
                "UPDATE task_spec_revisions SET spec_json=?, spec_sha256=? WHERE task_id=?",
                (json.dumps(changed), digest, intent["task_id"]),
            )
            connection.execute(
                "UPDATE task_specs SET spec_sha256=? WHERE task_id=?",
                (digest, intent["task_id"]),
            )
        with (
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            self.assertRaisesRegex(pickup.BureauPickupError, "lease-acquisition-failed"),
        ):
            pickup._acquire_groups(
                intent, request, pickup._run_directory(intent["run_id"]), groups=groups
            )
        acquire.assert_not_called()

    def test_read_scope_rejects_write_claim_without_workspace(self):
        intent, _, _, _, _, _ = self.read_scope_fixture(mode="write")
        for create_workspace in (False, True):
            with self.subTest(create_workspace=create_workspace):
                with self.assertRaisesRegex(
                    pickup.BureauPickupError, "repository-scope-required"
                ) as raised:
                    pickup._preflight_acquisition_groups(
                        intent, pickup._normalize_request(
                            self.request(create_workspace=create_workspace)
                        ),
                    )
                self.assertEqual(
                    "unambiguous-read-claim-required", raised.exception.details["reason"]
                )
                self.assertFalse(raised.exception.details["effect_started"])

    def test_read_scope_accepts_omitted_isolation(self):
        intent, key, head, _, _, _ = self.read_scope_fixture(isolation=...)
        request = pickup._normalize_request(self.request(create_workspace=False))
        groups = pickup._preflight_acquisition_groups(intent, request)
        scope = groups[0]["metadata"]["scope_manifest"]
        self.assertEqual(["read"], scope["effects"])
        self.assertEqual(head, scope["head"])
        self.assertEqual(
            scope, pickup._derive_read_repository_scopes(intent, request)[key]
        )

    def assert_read_scope_rejects_claim(self, **claim_options):
        intent, _, _, _, _, _ = self.read_scope_fixture(**claim_options)
        request = pickup._normalize_request(self.request(create_workspace=False))
        with self.assertRaisesRegex(
            pickup.BureauPickupError, "repository-scope-required"
        ) as raised:
            pickup._preflight_acquisition_groups(intent, request)
        self.assertEqual(
            "unambiguous-read-claim-required", raised.exception.details["reason"]
        )
        self.assertFalse(raised.exception.details["effect_started"])

    def test_read_scope_rejects_explicit_null_isolation(self):
        self.assert_read_scope_rejects_claim(isolation=None)

    def test_read_scope_rejects_invalid_isolation(self):
        self.assert_read_scope_rejects_claim(isolation="invalid")

    def test_read_scope_rejects_worktree_isolation(self):
        self.assert_read_scope_rejects_claim(isolation="worktree")

    def test_read_scope_rejects_duplicate_implicit_claim(self):
        self.assert_read_scope_rejects_claim(isolation=..., duplicate=True)

    def test_read_scope_rejects_implicit_write_claim(self):
        self.assert_read_scope_rejects_claim(mode="write", isolation=...)

    def test_read_scope_rejects_ambiguous_resource_mapping(self):
        intent, _, _, resource, directory, _ = self.read_scope_fixture()
        (directory / "alias.json").write_text(
            json.dumps({**resource, "id": "repo.alias"})
        )
        with self.assertRaisesRegex(pickup.BureauPickupError, "repository-scope-required") as raised:
            pickup._preflight_acquisition_groups(
                intent, pickup._normalize_request(self.request(create_workspace=False))
            )
        self.assertEqual("read-claim-resource-ambiguous", raised.exception.details["reason"])
        self.assertFalse(raised.exception.details["effect_started"])

    def test_read_scope_rejects_task_digest_drift_and_expiry(self):
        intent, _, _, _, _, _ = self.read_scope_fixture()
        request = pickup._normalize_request(self.request(create_workspace=False))
        with self.assertRaisesRegex(pickup.BureauPickupError, "read-repository-scope-task-drift"):
            pickup._preflight_acquisition_groups({**intent, "task_sha256": "f" * 64}, request)
        with self.assertRaisesRegex(pickup.BureauPickupError, "claim-intent-expired"):
            pickup._preflight_acquisition_groups({**intent, "expires_at_unix": 0}, request)

    def test_read_scope_rejects_detached_checkout(self):
        intent, _, head, _, _, git = self.read_scope_fixture()
        git("checkout", "--detach", head)
        with self.assertRaisesRegex(pickup.BureauPickupError, "read-repository-scope-identity-invalid"):
            pickup._preflight_acquisition_groups(
                intent, pickup._normalize_request(self.request(create_workspace=False))
            )

    def test_read_scope_rejects_git_drift_before_lease_effect(self):
        intent, key, _, _, _, git = self.read_scope_fixture()
        request = pickup._normalize_request(self.request(create_workspace=False))
        groups = pickup._preflight_acquisition_groups(intent, request)
        scope = groups[0]["metadata"]["scope_manifest"]
        git("commit", "--allow-empty", "-m", "drift")
        with self.assertRaisesRegex(pickup.BureauPickupError, "read-repository-scope-identity-drift"):
            pickup._verify_derived_read_scope_identities({key: scope})
        with (
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            self.assertRaisesRegex(pickup.BureauPickupError, "lease-acquisition-failed"),
        ):
            pickup._acquire_groups(
                intent, request, pickup._run_directory(intent["run_id"]), groups=groups
            )
        acquire.assert_not_called()

    def test_read_scope_recovery_rejects_drift_before_rebind(self):
        intent, key, _, _, _, git = self.read_scope_fixture()
        request = pickup._normalize_request(self.request(create_workspace=False))
        groups = pickup._preflight_acquisition_groups(intent, request)
        scope = groups[0]["metadata"]["scope_manifest"]
        lease = {
            **self.lease(key, intent["lease_owner_id"]),
            "purpose": f"Bureau coordinated pickup {intent['run_id']} group {key}",
            "expires_at_unix": int(time.time()) - 1,
        }
        acquisition = {
            "leases": [lease], "derived_repository_scopes": {key: scope},
        }
        git("commit", "--allow-empty", "-m", "drift after acquisition")
        with (
            mock.patch.object(pickup.resources, "inspect_resource", return_value=None),
            mock.patch.object(pickup, "_persisted_resource_lease", return_value=lease),
            mock.patch.object(pickup.resources, "rebind_same_owner_resources") as rebind,
            self.assertRaisesRegex(pickup.BureauPickupError, "read-repository-scope-identity-drift"),
        ):
            pickup._reacquire_orphaned_assignment_leases(
                intent, request, acquisition, pickup._run_directory(intent["run_id"]),
                allow_expired_rebind=True,
            )
        rebind.assert_not_called()

    def test_read_scope_does_not_override_foreign_lease_conflict(self):
        intent, key, _, _, _, _ = self.read_scope_fixture(isolation=...)
        request = pickup._normalize_request(self.request(create_workspace=False))
        groups = pickup._preflight_acquisition_groups(intent, request)
        with (
            mock.patch.object(
                pickup.resources, "acquire_resources",
                side_effect=pickup.resources.ResourceConflict(
                    key, "foreign-writer", int(time.time()) + 600
                ),
            ) as acquire,
            self.assertRaisesRegex(pickup.BureauPickupError, "lease-acquisition-failed"),
        ):
            pickup._acquire_groups(
                intent, request, pickup._run_directory(intent["run_id"]), groups=groups
            )
        self.assertEqual(["read"], acquire.call_args.kwargs["metadata"]["scope_manifest"]["effects"])
        self.assertIsNone(acquire.call_args.kwargs["nonconflict_proof"])

    def test_repository_scope_preflight_leaves_no_artifact_for_corrected_replay(
        self,
    ) -> None:
        repository = self.root / "repository"
        key = f"repo:{repository}"
        intent = self.intent([key])
        scope = {
            "schema_version": 1,
            "repository": str(repository),
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-branch",
            "worktree": str(repository),
            "effects": ["write"],
            "paths": [str(repository)],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        lease = self.lease(key, intent["lease_owner_id"])
        existing = {
            "status": "existing-assignment",
            "envelope": {"claim_intent": intent},
        }
        run_dir = pickup.STATE_ROOT / "runs" / intent["run_id"]
        corrected_request = self.request(
            create_workspace=False,
            repository_scope_manifests={key: scope},
        )
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    self.coordinated_status(intent),
                    existing,
                    self.coordinated_status(intent),
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "leases": [lease],
                },
            ) as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "repository-scope-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(
                    self.request(create_workspace=False)
                )
            self.assertFalse(raised.exception.details["effect_started"])
            self.assertFalse((run_dir / "request.json").exists())

            claimed = pickup.grabowski_bureau_pickup_execute(corrected_request)
            replayed = pickup.grabowski_bureau_pickup_execute(corrected_request)

        self.assertEqual("claimed", claimed["status"])
        self.assertEqual("existing-assignment", replayed["status"])
        acquire.assert_called_once()
        self.assertTrue((run_dir / "request.json").is_file())

    def test_multigroup_preflight_failure_precedes_all_acquisition_and_artifacts(
        self,
    ) -> None:
        repository = self.root / "repository"
        repo_key = f"repo:{repository}"
        other_key = f"path:{repository / 'target.py'}"
        intent = self.intent([repo_key, other_key])
        scope = {
            "schema_version": 1,
            "repository": str(repository),
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-branch",
            "worktree": str(repository),
            "effects": ["write"],
            "paths": [str(repository)],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        run_dir = pickup.STATE_ROOT / "runs" / intent["run_id"]
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "lease-acquisition-preflight-failed"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(
                    self.request(
                        create_workspace=False,
                        repository_scope_manifests={repo_key: scope},
                        nonconflict_proofs={"other": {}},
                    )
                )

        self.assertFalse(raised.exception.details["effect_started"])
        self.assertFalse((run_dir / "request.json").exists())
        acquire.assert_not_called()

    def test_invalid_nonconflict_proof_fails_before_journal_artifacts(self) -> None:
        intent = self.intent()
        run_dir = pickup.STATE_ROOT / "runs" / intent["run_id"]
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "lease-acquisition-preflight-failed"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(
                    self.request(nonconflict_proofs={"other": {}})
                )

        self.assertFalse(raised.exception.details["effect_started"])
        self.assertFalse((run_dir / "request.json").exists())
        acquire.assert_not_called()

    def test_nonconflict_scope_preflight_fails_before_journal_artifacts(
        self,
    ) -> None:
        repository = self.root / "repository"
        intent = self.intent([f"path:{repository / 'target.py'}"])
        run_dir = pickup.STATE_ROOT / "runs" / intent["run_id"]
        for case in ("missing", "unattested", "drift"):
            with self.subTest(case=case):
                group = self.valid_nonconflict_group(intent)
                if case == "missing":
                    group["metadata"].pop("scope_manifest")
                    group["metadata"].pop("scope_manifest_complete")
                elif case == "unattested":
                    group["metadata"].pop("scope_manifest_complete")
                else:
                    group["metadata"]["scope_manifest"] = {
                        **group["metadata"]["scope_manifest"],
                        "branch": "drifted-branch",
                    }
                pickup.nonconflict.validate_public_proof(group["nonconflict_proof"])
                with (
                    mock.patch.object(
                        pickup.bureau,
                        "_invoke_bureau",
                        return_value={"status": "claim-intent", "intent": intent},
                    ),
                    mock.patch.object(
                        pickup, "_acquisition_groups", return_value=[group]
                    ),
                    mock.patch.object(
                        pickup.resources, "acquire_resources"
                    ) as acquire,
                ):
                    with self.assertRaisesRegex(
                        pickup.BureauPickupError,
                        "lease-acquisition-preflight-failed",
                    ) as raised:
                        pickup.grabowski_bureau_pickup_execute(
                            self.request(lease_ttl_seconds=120)
                        )
                self.assertFalse(raised.exception.details["effect_started"])
                self.assertFalse((run_dir / "request.json").exists())
                acquire.assert_not_called()

    def test_nonconflict_lease_ttl_preflight_fails_before_journal_artifacts(
        self,
    ) -> None:
        repository = self.root / "repository"
        intent = self.intent([f"path:{repository / 'target.py'}"])
        group = self.valid_nonconflict_group(
            intent,
            proof_ttl_seconds=120,
            lease_ttl_seconds=300,
        )
        pickup.nonconflict.validate_public_proof(group["nonconflict_proof"])
        run_dir = pickup.STATE_ROOT / "runs" / intent["run_id"]
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ),
            mock.patch.object(pickup, "_acquisition_groups", return_value=[group]),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "lease-acquisition-preflight-failed",
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(
                    self.request(lease_ttl_seconds=300)
                )

        self.assertFalse(raised.exception.details["effect_started"])
        self.assertFalse((run_dir / "request.json").exists())
        acquire.assert_not_called()

    def test_work_admission_block_is_classified_with_bounded_evidence(self) -> None:
        repo_key = "repo:/tmp/repository"
        intent = self.intent([repo_key])
        intent["workspace"] = {
            "repository": "/tmp/repository",
            "source_head_at_intent": "a" * 40,
            "workspace_branch": "bureau/test-t001/0123456789",
            "workspace_path": "/tmp/worktrees/BUR-RUN-20260724T120000Z-0123456789",
        }
        blockers = [
            {
                "code": "dirty-worktree",
                "path": f"/tmp/repository-worktree-{index}",
                "detail": "x" * 2048,
            }
            for index in range(20)
        ]
        assessment = {
            "schema_version": 1,
            "kind": "grabowski.repository_work_admission",
            "repository": "/tmp/repository",
            "operation": "broad_repository_lease",
            "decision": "blocked",
            "blocker_codes": ["dirty-worktree", "foreign-lifecycle-owner"],
            "blockers": blockers,
            "next_action": "resolve repository overlap before retry",
            "assessment_sha256": "b" * 64,
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                side_effect=pickup.work_admission.WorkAdmissionBlocked(assessment),
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "lease-acquisition-work-admission-blocked",
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())

        self.assertEqual("lease-acquisition-failed", raised.exception.code)
        self.assertEqual(
            "lease-acquisition-work-admission-blocked", str(raised.exception)
        )
        self.assertEqual(
            "lease-acquisition-failed", raised.exception.as_dict()["code"]
        )
        self.assertEqual("work-admission-blocked", raised.exception.details["cause_code"])
        self.assertEqual(0, raised.exception.details["acquired_group_count"])
        self.assertEqual(
            {"required": False, "released": []},
            raised.exception.details["compensation"],
        )
        evidence = raised.exception.details["work_admission"]
        self.assertEqual("blocked", evidence["decision"])
        self.assertEqual(20, evidence["blocker_count"])
        self.assertTrue(evidence["blockers_truncated"])
        self.assertEqual(16, len(evidence["blockers"]))
        self.assertEqual(1024, len(evidence["blockers"][0]["detail"]))
        self.assertEqual("b" * 64, evidence["assessment_sha256"])
        release.assert_not_called()

    def test_partial_acquisition_is_compensated(self) -> None:
        bureau_key = "/home/alex/repos/bureau/.bureau-scopes/core-code"
        repo_key = "repo:/tmp/repository"
        keys = [f"path:{bureau_key}", repo_key]
        intent = self.intent(keys)
        scope = {
            "schema_version": 1,
            "repository": "/tmp/repository",
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-branch",
            "worktree": "/tmp/repository",
            "effects": ["write"],
            "paths": ["/tmp/repository"],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        first_lease = self.lease(keys[0], intent["lease_owner_id"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "claim-intent", "intent": intent},
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                side_effect=[
                    {"leases": [first_lease], "owner_id": intent["lease_owner_id"]},
                    RuntimeError("blocked"),
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [first_lease]},
            ) as release,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "lease-acquisition-failed"):
                pickup.grabowski_bureau_pickup_execute(
                    self.request(repository_scope_manifests={repo_key: scope})
                )
        release.assert_called_once_with(intent["lease_owner_id"], [keys[0]])

    def test_current_group_snapshot_failure_compensates_current_acquisition(self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        request = pickup._normalize_request(self.request())
        run_dir = pickup._run_directory(intent["run_id"])
        with (
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": []},
            ) as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "lease-acquisition-failed"
            ):
                pickup._acquire_groups(intent, request, run_dir)
        release.assert_called_once_with(intent["lease_owner_id"], [key])

    def test_current_group_journal_failure_compensates_current_acquisition(self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        request = pickup._normalize_request(self.request())
        run_dir = pickup._run_directory(intent["run_id"])
        real_write = pickup._write_bound_json

        def fail_lease_journal(path, value):
            if path.name.startswith("lease-acquired-"):
                raise OSError("journal unavailable")
            return real_write(path, value)

        with (
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup, "_write_bound_json", side_effect=fail_lease_journal),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "lease-acquisition-failed"):
                pickup._acquire_groups(intent, request, run_dir)
        release.assert_called_once_with(intent["lease_owner_id"], [key])

    def test_ambiguous_commit_recovers_existing_run_without_release(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {
                        "kind": "grabowski_bureau_intake_adapter_failure",
                        "code": "bureau-runtime-timeout",
                        "status": "unknown",
                        "ambiguity": True,
                    },
                    coordinated,
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(result["status"], "recovered")
        release.assert_not_called()

    def test_pre_effect_commit_refusal_compensates_and_raises(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {
                        "status": "explicit-registry-root-required",
                        "effect_started": False,
                        "ambiguity": False,
                    },
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-not-applied"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(
            raised.exception.details["result"]["status"], "commit-not-applied"
        )
        release.assert_called_once_with(intent["lease_owner_id"], [key])

    def test_coordinated_readback_text_cannot_trigger_missing_run_compensation(
        self,
    ) -> None:
        intent = self.intent()
        intent["worker_id"] = "agent unknown run"
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    coordinated,
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_execute(
                self.request(worker_id=intent["worker_id"])
            )
        self.assertEqual("claimed", result["status"])
        self.assertEqual(
            pickup._sha256(coordinated), result["run_readback_sha256"]
        )
        release.assert_not_called()

    def test_definitive_missing_run_accepts_legacy_state_error_unknown_run(self) -> None:
        run_id = "BUR-RUN-20260918T051635Z-28a07139b0"
        self.assertTrue(
            pickup._definitive_missing_run(
                {
                    "status": "failed",
                    "code": "state-error",
                    "detail": f"unknown run {run_id}",
                },
                expected_run_id=run_id,
            )
        )

    def test_definitive_missing_run_rejects_other_legacy_state_errors(self) -> None:
        run_id = "BUR-RUN-20260918T051635Z-28a07139b0"
        cases = [
            {
                "status": "failed",
                "code": "state-error",
                "detail": "database is locked",
            },
            {
                "status": "failed",
                "code": "state-error",
                "detail": "unknown run not-a-bureau-run",
            },
            {
                "status": "failed",
                "code": "state-error",
                "detail": "unknown run BUR-RUN-20260918T051636Z-28a07139b1",
            },
            {
                "status": "failed",
                "code": "state-error",
                "detail": f"unknown run {run_id}",
                "run": {"run_id": run_id},
            },
            {
                "status": "coordinated",
                "code": "state-error",
                "detail": f"unknown run {run_id}",
            },
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertFalse(
                    pickup._definitive_missing_run(
                        payload, expected_run_id=run_id
                    )
                )

    def test_lease_precondition_accepts_legacy_state_error_missing_run_before_commit(
        self,
    ) -> None:
        intent = self.intent()
        request = {
            "registry_root": str(self.registry_root),
            "coordination_root": str(self.coordination_root),
        }
        payload = {
            "status": "failed",
            "code": "state-error",
            "detail": f"unknown run {intent['run_id']}",
        }
        with mock.patch.object(pickup, "_coordination_status", return_value=payload):
            check = pickup._pickup_lease_commit_precondition(
                intent,
                request,
                allow_unknown_run=True,
            )
            check()

    def test_lease_precondition_rejects_other_legacy_state_error_before_commit(
        self,
    ) -> None:
        intent = self.intent()
        request = {
            "registry_root": str(self.registry_root),
            "coordination_root": str(self.coordination_root),
        }
        payload = {
            "status": "failed",
            "code": "state-error",
            "detail": "database is locked",
        }
        with mock.patch.object(pickup, "_coordination_status", return_value=payload):
            check = pickup._pickup_lease_commit_precondition(
                intent,
                request,
                allow_unknown_run=True,
            )
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "pickup-lease-authority-unavailable"
            ):
                check()

    def test_lease_precondition_rejects_legacy_state_error_for_different_run_before_commit(
        self,
    ) -> None:
        intent = self.intent()
        request = {
            "registry_root": str(self.registry_root),
            "coordination_root": str(self.coordination_root),
        }
        payload = {
            "status": "failed",
            "code": "state-error",
            "detail": "unknown run BUR-RUN-20260918T051636Z-28a07139b1",
        }
        with mock.patch.object(pickup, "_coordination_status", return_value=payload):
            check = pickup._pickup_lease_commit_precondition(
                intent,
                request,
                allow_unknown_run=True,
            )
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "pickup-lease-authority-unavailable"
            ):
                check()

    def test_definitive_missing_run_compensates_after_commit_failure(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "unknown", "code": "bureau-runtime-timeout"},
                    {"status": "error", "code": "unknown-run"},
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-not-applied"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(
            raised.exception.details["result"]["status"], "commit-not-applied"
        )
        release.assert_called_once_with(intent["lease_owner_id"], [key])

    def test_legacy_state_error_for_different_run_retains_leases_after_commit_failure(
        self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "unknown", "code": "bureau-runtime-timeout"},
                    {
                        "status": "failed",
                        "code": "state-error",
                        "detail": "unknown run BUR-RUN-20260918T051636Z-28a07139b1",
                    },
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-recovery-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(
            "recovery-required", raised.exception.details["result"]["status"]
        )
        release.assert_not_called()

    def test_unknown_run_code_with_run_evidence_retains_leases(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        contradictory = {
            "status": "error",
            "code": "unknown-run",
            "run": {"run_id": intent["run_id"]},
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "unknown", "code": "bureau-runtime-timeout"},
                    contradictory,
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-recovery-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(
            "recovery-required", raised.exception.details["result"]["status"]
        )
        release.assert_not_called()

    def create_acquisition_journal(self, intent, lease):
        run_dir = pickup._run_directory(intent["run_id"])
        value = {
            "schema_version": 1,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"],
            "leases": [lease],
            "groups": [],
        }
        value["acquisition_sha256"] = pickup._sha256(value)
        pickup._write_bound_json(run_dir / "acquisition.json", value)
        envelope = {
            "schema_version": 1,
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "claim_intent": intent,
        }
        workspace = intent.get("workspace")
        pickup._write_bound_json(
            run_dir / "commit-result.json",
            {
                "status": "claimed",
                "envelope": envelope,
                "run": {
                    "run_id": intent["run_id"],
                    "task_id": intent["task_id"],
                    "worker_id": intent["worker_id"],
                    "task_sha256": intent["task_sha256"],
                    "plan_sha256": intent["plan_sha256"],
                    "workspace_path": (
                        workspace.get("workspace_path")
                        if isinstance(workspace, dict)
                        else None
                    ),
                    "workspace_branch": (
                        workspace.get("workspace_branch")
                        if isinstance(workspace, dict)
                        else None
                    ),
                    "attempt": 1,
                },
            },
        )
        return run_dir, value

    def write_commit_result_journal(self, intent, run_dir):
        envelope = {
            "schema_version": 1,
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "claim_intent": intent,
        }
        workspace = intent.get("workspace")
        pickup._write_bound_json(
            run_dir / "commit-result.json",
            {
                "status": "claimed",
                "envelope": envelope,
                "run": {
                    "run_id": intent["run_id"],
                    "task_id": intent["task_id"],
                    "worker_id": intent["worker_id"],
                    "task_sha256": intent["task_sha256"],
                    "plan_sha256": intent["plan_sha256"],
                    "workspace_path": (
                        workspace.get("workspace_path")
                        if isinstance(workspace, dict)
                        else None
                    ),
                    "workspace_branch": (
                        workspace.get("workspace_branch")
                        if isinstance(workspace, dict)
                        else None
                    ),
                    "attempt": 1,
                },
            },
        )

    def write_registry_bound_request(self, run_dir, request, binding=None):
        selected = binding or self.default_registry_binding
        pickup._write_bound_json(
            run_dir / "registry-binding.json",
            selected["identity"],
        )
        bound_request = {
            **request,
            "registry_binding_sha256": selected["identity"]["binding_sha256"],
        }
        pickup._write_bound_json(run_dir / "request.json", bound_request)
        return bound_request

    def terminal_status(self, intent, state="failed"):
        return self.coordinated_status(intent, state=state)

    def test_journal_bound_release_rejects_registry_tree_drift(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _acquisition = self.create_acquisition_journal(intent, lease)
        binding, _managed, tracked = self.canonical_registry_binding_fixture()
        request = pickup._normalize_request(
            self.request(registry_root=str(self.registry_root))
        )
        self.write_registry_bound_request(run_dir, request, binding)
        tracked.write_text('{"queue":["drift"]}\n', encoding="utf-8")
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "canonical-registry-tree-drift"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        invoke.assert_not_called()
        release.assert_not_called()

    def test_release_uses_journal_bound_coordination_root(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _acquisition = self.create_acquisition_journal(intent, lease)
        request = pickup._normalize_request(self.request())
        self.write_registry_bound_request(run_dir, request)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ) as invoke,
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[lease, None]
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ),
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        argv = invoke.call_args.args[0]
        self.assertEqual(
            request["coordination_root"], argv[argv.index("--state-root") + 1]
        )
        self.assertEqual("journal-bound", result["root_binding_source"])

    def test_legacy_release_uses_implicit_state_and_gates_legacy_path(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _acquisition = self.create_acquisition_journal(intent, lease)
        legacy_request = pickup._normalize_request(self.request())
        legacy_request.pop("coordination_root")
        pickup._write_bound_json(run_dir / "request.json", legacy_request)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ) as invoke,
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[lease, None]
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ),
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertNotIn("--state-root", invoke.call_args.args[0])
        self.assertEqual("legacy-journal-implicit-state", result["root_binding_source"])
        pickup.operator._require_operator_mutation.assert_any_call(
            "bureau_mutation", path=str(pickup.LEGACY_COORDINATION_ROOT)
        )

    def test_published_pr_handoff_recovers_after_lost_confirmation(self):
        from contextlib import ExitStack
        import grabowski_checkouts as checkouts

        intent = self.intent()
        intent["workspace"] = {
            "workspace_path": str(self.root / "writer"),
            "workspace_branch": "test-branch",
        }
        run_id = intent["run_id"]
        owner = intent["lease_owner_id"]
        keys = intent["required_resource_keys"]
        binding = {
            "registry_root": str(self.registry_root),
            "coordination_root": str(self.coordination_root),
            "registry_binding": self.default_registry_binding,
        }
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                pickup.resources, "RESOURCE_DB", self.root / "isolated-resource.sqlite3",
            ))
            lease = pickup.resources.acquire_resources(
                owner, keys, purpose="isolated PR handoff fixture",
                metadata={"run_id": run_id, "claim_intent_sha256": intent["intent_sha256"]},
            )["leases"][0]
            run_dir, _ = self.create_acquisition_journal(intent, lease)
            pickup._write_bound_json(run_dir / "intent.json", intent)
            committed = pickup._read_bound_json(
                run_dir / "commit-result.json", label="commit-result",
            )
            # Change only the isolated test fixture before deriving its binding.
            committed["envelope"]["task"] = {"execution": {
                "mode": "interactive-agent",
                "working_repository": str(self.root / "repo"),
            }}
            (run_dir / "commit-result.json").unlink()
            pickup._write_bound_json(run_dir / "commit-result.json", committed)
            identity = pickup._journal_run_identity(run_dir, intent)
            head = "b" * 40
            publication = {
                "run_id": run_id,
                "task_id": identity["task_id"],
                "envelope_sha256": identity["envelope_sha256"],
                "repository": "heimgewebe/example",
                "pull_request": 7,
                "head_sha": head,
            }
            status = self.coordinated_status(intent)
            status["run"].update(identity)
            status["lease"] = {"status": "active-bound"}

            def readback(*_):
                return status, binding

            def invoke(argv, **kwargs):
                if "--retire-published-pr" in argv:
                    digest = argv[argv.index("--retirement-sha256") + 1]
                    proof = pickup._read_bound_json(
                        run_dir / f"pr-retirement-{digest}.json", label="retirement",
                    )
                    self.assertEqual(identity, proof["identity"])
                    self.assertEqual(digest, pickup._sha256(proof))
                    status["run"].update(
                        state="verifying", external_system="github-pr",
                        external_id=f"github-pr:heimgewebe/example#7@{head}",
                    )
                    status["release"].update(
                        writer_retired=True, publication=publication, confirmed=False,
                    )
                elif "--confirm-pr-release" in argv:
                    self.assertIsNotNone(pickup.resources.read_bureau_pr_owner_release(run_id))
                    if not lost[0]:
                        status["release"]["confirmed"] = True
                    lost[0] = False
                return {"status": "fixture-reply-unavailable"}

            lost = [True]
            stack.enter_context(mock.patch.object(
                pickup, "_coordination_status_for_binding", side_effect=readback,
            ))
            stack.enter_context(mock.patch.object(
                pickup, "_bound_bureau_call", side_effect=lambda _, call: call(),
            ))
            stack.enter_context(mock.patch.object(
                pickup.bureau, "_invoke_bureau", side_effect=invoke,
            ))
            stack.enter_context(mock.patch.object(
                checkouts, "_worktree_for_path",
                return_value=(self.root, self.root, {"head": head}),
            ))
            stack.enter_context(mock.patch.object(checkouts, "_require_expected"))
            stack.enter_context(mock.patch.object(checkouts, "_require_clean_linked"))
            liveness = stack.enter_context(mock.patch.object(
                checkouts, "_linked_checkout_coordination",
                return_value={
                    "blocking": False,
                    "blocking_counts": {"resource_leases": 0, "tasks": 0, "processes": 0},
                },
            ))
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "pr-retirement-release-confirmation-pending",
            ):
                pickup._release_published_pr_locked(run_id, binding, run_dir, 7)
            receipt = pickup.resources.read_bureau_pr_owner_release(run_id)
            self.assertTrue(receipt["release_confirmed"])
            self.assertEqual([], pickup.resources.list_resources(owner_id=owner))
            pickup.resources.acquire_resources("operator:successor", keys, purpose="successor")
            liveness.reset_mock()
            result = pickup._release_published_pr_locked(run_id, binding, run_dir, 7)
            self.assertTrue(result["verification_pending"])
            self.assertEqual(receipt, result["release"])
            liveness.assert_not_called()
            self.assertEqual(
                "operator:successor", pickup.resources.inspect_resource(keys[0])["owner_id"],
            )

    def test_published_pr_retirement_rejects_writer_repair(self):
        run = {"state": "verifying", "external_system": "github-pr"}
        self.assertFalse(pickup._classify_execution_binding(run)["actively_bound"])
        with self.assertRaisesRegex(pickup.BureauPickupError, "writer-retired"):
            pickup._existing_assignment_repair_external_binding(run)

    def test_release_never_creates_a_missing_run(self) -> None:
        run_id = self.intent()["run_id"]
        path = pickup.STATE_ROOT / "runs" / run_id
        self.assertFalse(path.exists())
        with self.assertRaises(pickup.BureauPickupError):
            pickup.grabowski_bureau_pickup_release(run_id)
        self.assertFalse(path.exists())

    def test_release_denied_before_run_lock(self) -> None:
        intent = self.intent()
        with (
            mock.patch.object(pickup, "_own_pr_convergence_attempt_lock") as lock,
            mock.patch.object(pickup.operator, "_require_operator_mutation", side_effect=PermissionError),
            self.assertRaises(PermissionError),
        ):
            pickup.grabowski_bureau_pickup_release(intent["run_id"])
        lock.assert_not_called()

    def test_release_rejects_noncanonical_run_before_lock(self) -> None:
        with (
            mock.patch.object(pickup, "_own_pr_convergence_attempt_lock") as lock,
            self.assertRaises(ValueError),
        ):
            pickup.grabowski_bureau_pickup_release("../" + self.intent()["run_id"])
        lock.assert_not_called()

    def test_release_requires_terminal_readback(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent, state="running"),
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "run-still-active"):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        release.assert_not_called()

    def test_terminal_release_removes_expired_original_row(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                original = pickup.resources.acquire_resources(
                    intent["lease_owner_id"], [key], purpose="test terminal release",
                    ttl_seconds=120, metadata={"fixture": True},
                )["leases"][0]
            self.create_acquisition_journal(intent, original)
            with (
                mock.patch.object(pickup.resources, "_now", return_value=221),
                mock.patch.object(pickup.bureau, "_invoke_bureau",
                                  return_value=self.terminal_status(intent, state="orphaned")),
            ):
                self.assertIsNone(pickup.resources.inspect_resource(key))
                self.assertEqual(1, pickup.resources.count_resources(
                    owner_id=intent["lease_owner_id"], include_expired=True))
                result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
                self.assertEqual([key], result["released_resource_keys"])
                self.assertEqual(0, pickup.resources.count_resources(
                    owner_id=intent["lease_owner_id"], include_expired=True))
                replay = pickup.grabowski_bureau_pickup_release(intent["run_id"])
                self.assertEqual("already-released", replay["status"])

    def test_terminal_release_preserves_immutable_prior_result_with_expired_row(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                original = pickup.resources.acquire_resources(
                    intent["lease_owner_id"], [key], purpose="test terminal release",
                    ttl_seconds=120, metadata={"fixture": True},
                )["leases"][0]
            run_dir, _ = self.create_acquisition_journal(intent, original)
            saved = run_dir / "release-result.json"
            pickup._write_bound_json(saved, {
                "schema_version": 1, "status": "no-op",
                "owner_id": intent["lease_owner_id"], "released": [],
                "released_resource_keys": [], "preserved_resource_keys": [key],
            })
            before = saved.read_bytes()
            with (
                mock.patch.object(pickup.resources, "_now", return_value=221),
                mock.patch.object(pickup.bureau, "_invoke_bureau",
                                  return_value=self.terminal_status(intent, state="orphaned")),
                mock.patch.object(pickup.resources, "release_resources") as release,
            ):
                with self.assertRaisesRegex(pickup.BureauPickupError,
                                            "terminal-release-existing-result-owner-rows"):
                    pickup.grabowski_bureau_pickup_release(intent["run_id"])
                release.assert_not_called()
                self.assertEqual(before, saved.read_bytes())
                self.assertEqual(1, pickup.resources.count_resources(
                    owner_id=intent["lease_owner_id"], include_expired=True))

    def test_terminal_release_preserves_expired_foreign_successor_row(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        foreign = "bureau-run:fixture-foreign"
        with mock.patch.object(pickup.resources, "RESOURCE_DB", self.root / "leases.sqlite3"):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                original = pickup.resources.acquire_resources(
                    intent["lease_owner_id"], [key], purpose="test terminal release",
                    ttl_seconds=120, metadata={"fixture": True},
                )["leases"][0]
            self.create_acquisition_journal(intent, original)
            with mock.patch.object(pickup.resources, "_now", return_value=221):
                successor = pickup.resources.acquire_resources(
                    foreign, [key], purpose="test successor",
                    ttl_seconds=120, metadata={"fixture": "successor"},
                )["leases"][0]
            with (
                mock.patch.object(pickup.resources, "_now", return_value=342),
                mock.patch.object(pickup.bureau, "_invoke_bureau",
                                  return_value=self.terminal_status(intent, state="orphaned")),
            ):
                result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
                self.assertEqual([], result["released_resource_keys"])
                self.assertEqual([key], result["preserved_resource_keys"])
                self.assertEqual(successor, pickup.resources.inspect_resource(
                    key, include_expired=True))
                self.assertEqual(1, pickup.resources.count_resources(
                    owner_id=foreign, include_expired=True))

    def test_terminal_release_checks_snapshot_and_releases_exact_keys(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            gate = pickup.operator._require_operator_mutation
            gate.reset_mock()
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual(result["status"], "released")
        self.assertEqual([c.args[0] for c in gate.call_args_list],
                         ["bureau_mutation", "bureau_mutation", "resource_lease"])
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(lease)],
        )

    def test_terminal_release_maps_release_snapshot_race_to_pickup_error(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                return_value=lease,
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                side_effect=RuntimeError(
                    f"Resource lease changed before release: {key}"
                ),
            ),
        ):
            with self.assertRaises(pickup.BureauPickupError) as caught:
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("lease-release-generation-changed", caught.exception.code)
        self.assertEqual(key, caught.exception.details["resource_key"])
        self.assertIn(
            "retry bureau-pickup-release",
            caught.exception.details["recommended_next_action"],
        )

    def test_terminal_release_preserves_strict_foreign_successor_and_releases_owner_keys(
        self,
    ) -> None:
        owner_key = "path:/tmp/a-pickup-owner"
        foreign_key = "path:/tmp/z-pickup-foreign"
        intent = self.intent([owner_key, foreign_key])
        owner_lease = self.lease(owner_key, intent["lease_owner_id"])
        historical_foreign = self.lease(foreign_key, intent["lease_owner_id"])
        run_dir = pickup._run_directory(intent["run_id"])
        acquisition = {
            "schema_version": 1,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"],
            "leases": [owner_lease, historical_foreign],
            "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        pickup._write_bound_json(run_dir / "acquisition.json", acquisition)
        reacquired_at = historical_foreign["expires_at_unix"] + 1
        foreign_before = {
            **self.lease(foreign_key, "controller:foreign-successor"),
            "acquired_at_unix": reacquired_at,
            "updated_at_unix": reacquired_at,
            "expires_at_unix": reacquired_at + 300,
        }
        foreign_after = dict(foreign_before)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[owner_lease, foreign_before, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [owner_lease]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("released", result["status"])
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [owner_key],
            expected_leases=[pickup._lease_snapshot(owner_lease)],
        )
        self.assertEqual([owner_key], result["released_resource_keys"])
        self.assertEqual([foreign_key], result["preserved_resource_keys"])
        self.assertEqual(foreign_before, foreign_after)

    def test_release_reuses_stable_terminal_readback_when_deadline_changes(
        self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        stored = self.terminal_status(intent)
        stored["lease"] = {
            "status": "terminal-released-or-expired",
            "error": {
                "code": "lease-expired",
                "details": {"required_after_unix": 10},
            },
        }
        current = json.loads(json.dumps(stored))
        current["lease"]["error"]["details"]["required_after_unix"] = 20
        pickup._write_bound_json(run_dir / "terminal-readback.json", stored)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=current,
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("released", result["status"])
        self.assertEqual(
            pickup._sha256(stored), result["terminal_readback_sha256"]
        )
        self.assertEqual(
            stored,
            pickup._read_bound_json(
                run_dir / "terminal-readback.json", label="terminal-readback"
            ),
        )
        self.assertTrue((run_dir / "release-result.json").is_file())
        release.assert_not_called()
        self.assertEqual([key], result["preserved_resource_keys"])
        self.assertEqual("no-op", result["release"]["status"])

    def test_release_reuses_terminal_readback_after_owner_leases_become_missing(
        self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        stored = self.terminal_status(intent)
        stored["lease"] = {
            "status": "terminal-released-or-expired",
            "error": {
                "code": "lease-expired",
                "details": {
                    "resource_key": key,
                    "expires_at_unix": 10,
                    "required_after_unix": 20,
                },
            },
        }
        current = json.loads(json.dumps(stored))
        current["lease"]["error"] = {
            "code": "lease-resources-missing",
            "details": {"missing": [key]},
        }
        pickup._write_bound_json(run_dir / "terminal-readback.json", stored)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=current,
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("released", result["status"])
        self.assertEqual(
            pickup._sha256(stored), result["terminal_readback_sha256"]
        )
        self.assertEqual(
            stored,
            pickup._read_bound_json(
                run_dir / "terminal-readback.json", label="terminal-readback"
            ),
        )
        self.assertTrue((run_dir / "release-result.json").is_file())
        release.assert_not_called()
        self.assertEqual([key], result["preserved_resource_keys"])
        self.assertEqual("no-op", result["release"]["status"])

    def test_release_rejects_missing_terminal_resource_outside_release_set(
        self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        stored = self.terminal_status(intent)
        stored["lease"] = {
            "status": "terminal-released-or-expired",
            "error": {
                "code": "lease-expired",
                "details": {
                    "resource_key": key,
                    "expires_at_unix": 10,
                    "required_after_unix": 20,
                },
            },
        }
        current = json.loads(json.dumps(stored))
        current["lease"]["error"] = {
            "code": "lease-resources-missing",
            "details": {"missing": ["component:foreign"]},
        }
        pickup._write_bound_json(run_dir / "terminal-readback.json", stored)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=current,
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "terminal-readback-drift"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        release.assert_not_called()

    def test_release_rejects_nontext_missing_terminal_resource(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        stored = self.terminal_status(intent)
        stored["lease"] = {
            "status": "terminal-released-or-expired",
            "error": {
                "code": "lease-expired",
                "details": {
                    "resource_key": key,
                    "expires_at_unix": 10,
                    "required_after_unix": 20,
                },
            },
        }
        current = json.loads(json.dumps(stored))
        current["lease"]["error"] = {
            "code": "lease-resources-missing",
            "details": {"missing": [{"resource_key": key}]},
        }
        pickup._write_bound_json(run_dir / "terminal-readback.json", stored)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=current,
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "terminal-readback-drift"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        release.assert_not_called()

    def test_release_rejects_terminal_lease_error_drift(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        stored = self.terminal_status(intent)
        stored["lease"] = {
            "status": "terminal-released-or-expired",
            "error": {
                "code": "lease-expired",
                "details": {
                    "resource_key": key,
                    "required_after_unix": 10,
                },
            },
        }
        current = json.loads(json.dumps(stored))
        current["lease"]["error"]["details"]["resource_key"] = "other"
        current["lease"]["error"]["details"]["required_after_unix"] = 20
        pickup._write_bound_json(run_dir / "terminal-readback.json", stored)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=current,
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "terminal-readback-drift"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        release.assert_not_called()

    def test_release_rejects_stable_terminal_readback_drift(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        stored = self.terminal_status(intent)
        stored["run"] = {**stored["run"], "task_id": "OTHER-TASK"}
        pickup._write_bound_json(run_dir / "terminal-readback.json", stored)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "terminal-readback-drift"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        release.assert_not_called()

    def test_active_current_run_cannot_reuse_terminal_readback(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        stored = self.terminal_status(intent)
        pickup._write_bound_json(run_dir / "terminal-readback.json", stored)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent, state="running"),
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "run-still-active"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual(
            stored,
            pickup._read_bound_json(
                run_dir / "terminal-readback.json", label="terminal-readback"
            ),
        )
        release.assert_not_called()

    def test_release_rejects_metadata_drift(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        drifted = dict(lease)
        drifted["metadata_sha256"] = "b" * 64
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=drifted
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "lease-release-metadata-drift"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        release.assert_not_called()

    def test_release_allows_renewed_lease_with_same_metadata(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        renewed = dict(lease)
        renewed["updated_at_unix"] = lease["updated_at_unix"] + 60
        renewed["expires_at_unix"] = lease["expires_at_unix"] + 300
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[renewed, None]
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [renewed]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("released", result["status"])
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(renewed)],
        )

    def test_release_snapshot_guards_reacquired_lease_with_same_lineage(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        reacquired = dict(lease)
        reacquired["acquired_at_unix"] = lease["expires_at_unix"] + 1
        reacquired["updated_at_unix"] = reacquired["acquired_at_unix"]
        reacquired["expires_at_unix"] = reacquired["acquired_at_unix"] + 300
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[reacquired, None]
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [reacquired]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("released", result["status"])
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(reacquired)],
        )

    def test_release_rejects_unknown_run_state(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent, state="weird-state"),
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "run-not-terminal"):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        release.assert_not_called()

    def test_release_rejects_acquisition_mode_drift(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        (run_dir / "acquisition.json").chmod(0o644)
        with mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke:
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "acquisition-mode-invalid"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        invoke.assert_not_called()

    def test_release_rejects_hardlinked_acquisition_journal(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        (run_dir / "acquisition-link.json").hardlink_to(
            run_dir / "acquisition.json"
        )
        with mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke:
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "acquisition-hardlink-invalid"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        invoke.assert_not_called()

    def test_release_rejects_tampered_acquisition_journal(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, value = self.create_acquisition_journal(intent, lease)
        value["task_id"] = "TAMPERED"
        (run_dir / "acquisition.json").write_text(
            json.dumps(value), encoding="utf-8"
        )
        with mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke:
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "acquisition-digest-mismatch"
            ):
                pickup.grabowski_bureau_pickup_release(intent["run_id"])
        invoke.assert_not_called()

    def test_lease_free_claim_omits_lease_binding(self) -> None:
        intent = self.intent([])
        intent["required_resource_keys"] = []
        with mock.patch.object(
            pickup.bureau,
            "_invoke_bureau",
            side_effect=[
                {"status": "claim-intent", "intent": intent},
                {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                self.coordinated_status(intent),
            ],
        ) as invoke:
            result = pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(result["status"], "claimed")
        commit_argv = invoke.call_args_list[1].args[0]
        self.assertNotIn("--lease-binding", commit_argv)

    def test_bureau_effect_gate_ttl_is_capped_at_300_seconds(self) -> None:
        key = pickup.bureau_leases.BUREAU_WORKTREE_ADMIN_KEY
        intent = self.intent([key])
        lease = self.lease(key, intent["lease_owner_id"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    self.coordinated_status(intent),
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ) as acquire,
        ):
            pickup.grabowski_bureau_pickup_execute(
                self.request(lease_ttl_seconds=900)
            )
        self.assertEqual(acquire.call_args.kwargs["ttl_seconds"], 300)

    def test_commit_exception_uses_authoritative_readback(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    RuntimeError("transport lost"),
                    coordinated,
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(result["status"], "recovered")
        release.assert_not_called()

    def test_successful_commit_without_authoritative_readback_retains_leases(
        self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    RuntimeError("readback unavailable"),
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-recovery-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(
            "recovery-required", raised.exception.details["result"]["status"]
        )
        release.assert_not_called()

    def test_successful_commit_rejects_mismatched_run_readback(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        mismatched = self.coordinated_status(intent)
        mismatched["run"] = {**mismatched["run"], "task_id": "OTHER-TASK"}
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    mismatched,
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-recovery-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(
            "claim-readback-run-binding-mismatch",
            raised.exception.details["result"]["recovery"]["readback_error_code"],
        )
        release.assert_not_called()

    def test_claim_readback_rejects_each_authoritative_binding_drift(self) -> None:
        intent = self.intent()
        acquisition = {
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "owner_id": intent["lease_owner_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"],
        }
        cases = [
            (
                "run",
                {"run": {"run_id": "BUR-RUN-20260724T000000Z-ffffffffff"}},
                "claim-readback-run-binding-mismatch",
            ),
            (
                "task",
                {"run": {"task_id": "OTHER-TASK"}},
                "claim-readback-run-binding-mismatch",
            ),
            (
                "worker",
                {"run": {"worker_id": "other-worker"}},
                "claim-readback-run-binding-mismatch",
            ),
            (
                "intent",
                {"claim_intent_sha256": "9" * 64},
                "claim-readback-intent-mismatch",
            ),
            (
                "release-owner",
                {"release": {"owner_id": "bureau-run:other"}},
                "claim-readback-release-binding-mismatch",
            ),
            (
                "release-resources",
                {"release": {"resource_keys": []}},
                "claim-readback-release-binding-mismatch",
            ),
            (
                "release-intent",
                {"release": {"claim_intent_sha256": "9" * 64}},
                "claim-readback-release-binding-mismatch",
            ),
            (
                "blocking",
                {"blocking": True},
                "claim-readback-blocking-or-incomplete",
            ),
        ]
        for label, changes, expected in cases:
            with self.subTest(binding=label):
                status = self.coordinated_status(intent)
                for key, value in changes.items():
                    status[key] = (
                        {**status[key], **value}
                        if isinstance(value, dict) and isinstance(status.get(key), dict)
                        else value
                    )
                with self.assertRaisesRegex(pickup.BureauPickupError, expected):
                    pickup._validate_claim_readback(status, intent, acquisition)

    def test_successful_commit_rejects_non_boolean_release_requirement(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        malformed = self.coordinated_status(intent)
        malformed["release"] = {**malformed["release"], "required": 1}
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    {"status": "claimed", "run": {"run_id": intent["run_id"]}},
                    malformed,
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-recovery-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        self.assertEqual(
            "claim-readback-release-binding-mismatch",
            raised.exception.details["result"]["recovery"]["readback_error_code"],
        )
        release.assert_not_called()

    def test_commit_and_readback_failure_retains_leases_as_recovery_required(self,
    ) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "claim-intent", "intent": intent},
                    RuntimeError("commit transport lost"),
                    RuntimeError("readback unavailable"),
                ],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={"leases": [lease], "owner_id": intent["lease_owner_id"]},
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-commit-recovery-required"
            ) as raised:
                pickup.grabowski_bureau_pickup_execute(self.request())
        result = raised.exception.details["result"]
        self.assertEqual(result["status"], "recovery-required")
        self.assertEqual(
            result["recovery"]["lease_owner_id"], intent["lease_owner_id"]
        )
        release.assert_not_called()

    def test_release_retry_is_idempotent_after_leases_are_absent(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        prior = {"owner_id": intent["lease_owner_id"], "released": [lease]}
        pickup._write_bound_json(run_dir / "release-result.json", prior)
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=None
            ) as inspect,
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual(result["status"], "already-released")
        self.assertEqual(inspect.call_count, 1)
        invoke.assert_not_called()
        release.assert_not_called()

    def test_release_retry_ignores_foreign_successor_lease(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _value = self.create_acquisition_journal(intent, lease)
        prior = {"owner_id": intent["lease_owner_id"], "released": [lease]}
        pickup._write_bound_json(run_dir / "release-result.json", prior)
        foreign = self.lease(key, "bureau-run:foreign-successor")
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=foreign
            ) as inspect,
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("already-released", result["status"])
        inspect.assert_called_once_with(key, include_expired=True)
        invoke.assert_not_called()
        release.assert_not_called()

    def test_terminal_release_ignores_foreign_successor_lease(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        self.create_acquisition_journal(intent, lease)
        foreign = self.lease(key, "bureau-run:foreign-successor")
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value=self.terminal_status(intent),
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, foreign],
            ) as inspect,
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_release(intent["run_id"])
        self.assertEqual("released", result["status"])
        self.assertEqual(2, inspect.call_count)
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(lease)],
        )

    def test_exact_retry_recovers_own_existing_assignment_after_intent_expiry(self,
    ) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        intent["expires_at_unix"] = int(time.time()) - 60
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[existing, coordinated],
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual(result["status"], "existing-assignment")
        self.assertEqual(
            result["acquisition_sha256"], acquisition["acquisition_sha256"]
        )
        acquire.assert_not_called()

    def test_existing_assignment_reacquires_expired_lease(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group other"
        group = pickup._acquisition_groups(intent, normalized)[0]
        resource_db = self.root / "resources.sqlite3"
        with mock.patch.object(pickup.resources, "RESOURCE_DB", resource_db):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                acquired = pickup.resources.acquire_resources(
                    intent["lease_owner_id"],
                    [key],
                    purpose=purpose,
                    ttl_seconds=120,
                    metadata=group["metadata"],
                    nonconflict_proof=None,
                )
            original = acquired["leases"][0]
            self.assertEqual(220, original["expires_at_unix"])
            run_dir, acquisition = self.create_acquisition_journal(intent, original)
            pickup._write_bound_json(run_dir / "request.json", normalized)
            pickup._write_bound_json(run_dir / "intent.json", intent)
            existing = {
                "status": "existing-assignment",
                "run": {"run_id": intent["run_id"], "state": "assigned"},
                "envelope": {"claim_intent": intent},
            }
            blocking = self.bound_coordinated_status(intent, blocking=True)
            blocking["lease"] = {
                "status": "active-binding-drift",
                "error": {
                    "code": "lease-expired",
                    "details": {
                        "resource_key": key,
                        "expires_at_unix": original["expires_at_unix"],
                        "required_after_unix": original["expires_at_unix"] + 1,
                    },
                },
            }
            with (
                mock.patch.object(pickup.resources, "_now", return_value=221),
                mock.patch.object(
                    pickup.bureau,
                    "_invoke_bureau",
                    side_effect=[existing, blocking, self.coordinated_status(intent)],
                ),
                mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            ):
                self.assertIsNone(pickup.resources.inspect_resource(key))
                result = pickup.grabowski_bureau_pickup_execute(request)
                rebound = pickup.resources.inspect_resource(key)
        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )
        acquire.assert_not_called()
        self.assertIsNotNone(rebound)
        self.assertEqual(intent["lease_owner_id"], rebound["owner_id"])
        self.assertEqual(purpose, rebound["purpose"])
        self.assertEqual(original["metadata_sha256"], rebound["metadata_sha256"])
        self.assertEqual(original["acquired_at_unix"], rebound["acquired_at_unix"])
        self.assertEqual(221, rebound["updated_at_unix"])
        self.assertGreater(rebound["expires_at_unix"], 221)
        receipt = pickup._read_bound_json(
            run_dir / "lease-reacquire.json", label="lease reacquire"
        )
        self.assertEqual([key], receipt["resource_keys"])
        self.assertEqual("same-owner-rebind", receipt["groups"][0]["method"])

    def test_existing_assignment_repair_reauthorizes_effective_root_before_resource_effect(self) -> None:
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        canonical = self.orphan_recovery_binding(
            self.root / "reauthorize-runtime-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        request = {
            "registry_root": str(self.registry_root),
            "coordination_root": str(self.coordination_root),
        }
        blocking = {
            "lease": {
                "status": "active-binding-drift",
                "error": {"code": "lease-expired"},
            }
        }
        with (
            mock.patch.object(
                pickup,
                "_existing_assignment_repair_authority",
                return_value=({}, {}, canonical, None),
            ),
            mock.patch.object(
                pickup.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("canonical root denied"),
            ) as authorize,
            mock.patch.object(pickup.resources, "inspect_resource") as inspect,
            mock.patch.object(pickup, "_heartbeat_lease_repair") as heartbeat,
            self.assertRaises(PermissionError),
        ):
            pickup._repair_existing_assignment_lease_binding(
                blocking,
                {},
                request,
                {},
                self.root,
                self.default_registry_binding,
            )
        authorize.assert_called_once_with(
            "bureau_mutation", path=canonical["identity"]["registry_root"]
        )
        inspect.assert_not_called()
        heartbeat.assert_not_called()

    def test_existing_assignment_repair_carries_proven_binding_to_heartbeat(self) -> None:
        request = pickup._normalize_request(self.request())
        request_before = dict(request)
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        canonical = self.orphan_recovery_binding(
            self.root / "repair-runtime-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group other"
        group = pickup._acquisition_groups(intent, request)[0]
        resource_db = self.root / "resources-proven-binding.sqlite3"
        with mock.patch.object(pickup.resources, "RESOURCE_DB", resource_db):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                original = pickup.resources.acquire_resources(
                    intent["lease_owner_id"],
                    [key],
                    purpose=purpose,
                    ttl_seconds=120,
                    metadata=group["metadata"],
                    nonconflict_proof=None,
                )["leases"][0]
            run_dir, acquisition = self.create_acquisition_journal(intent, original)
            blocking = self.bound_coordinated_status(intent, blocking=True)
            blocking["lease"] = {
                "status": "active-binding-drift",
                "error": {
                    "code": "lease-expired",
                    "details": {
                        "resource_key": key,
                        "expires_at_unix": original["expires_at_unix"],
                    },
                },
            }
            with (
                mock.patch.object(
                    pickup, "_coordination_status", return_value=blocking
                ),
                mock.patch.object(pickup.resources, "_now", return_value=221),
                mock.patch.object(
                    pickup,
                    "_existing_assignment_repair_revision_authority",
                    return_value=(canonical, None),
                ) as select_binding,
                mock.patch.object(
                    pickup, "_current_registry_revision_proof", return_value={}
                ),
                mock.patch.object(
                    pickup,
                    "_heartbeat_lease_repair",
                    side_effect=self.lease_repair_heartbeat_readback,
                ) as heartbeat,
                mock.patch.object(
                    pickup.operator, "_require_operator_mutation"
                ) as authorize,
            ):
                self.assertIsNone(pickup.resources.inspect_resource(key))
                (
                    repaired,
                    effective_binding,
                    successor_proof_obligation,
                ) = pickup._repair_existing_assignment_lease_binding(
                    blocking,
                    intent,
                    request,
                    acquisition,
                    run_dir,
                    self.default_registry_binding,
                    return_binding=True,
                )
        self.assertTrue(repaired)
        self.assertEqual(canonical, effective_binding)
        self.assertIsNone(successor_proof_obligation)
        select_binding.assert_called_once_with(self.default_registry_binding)
        # Bureau mutation and nested resource inspection each retain their own gate.
        bureau_call = mock.call("bureau_mutation", path=canonical["identity"]["registry_root"])
        resource_call = mock.call("resource_lease")
        self.assertEqual(1, authorize.call_args_list.count(bureau_call))
        self.assertGreaterEqual(authorize.call_args_list.count(resource_call), 1)
        self.assertEqual(len(authorize.call_args_list), authorize.call_args_list.count(bureau_call) + authorize.call_args_list.count(resource_call))
        heartbeat.assert_called_once()
        heartbeat_args = heartbeat.call_args.args
        self.assertEqual(canonical, heartbeat_args[3])
        self.assertEqual(
            canonical["identity"]["registry_root"],
            heartbeat_args[1]["registry_root"],
        )
        self.assertEqual(
            request["coordination_root"],
            heartbeat_args[1]["coordination_root"],
        )
        self.assertEqual(request_before, request)

    def test_existing_assignment_repair_persists_successor_proof_before_resource_effect(self) -> None:
        request = pickup._normalize_request(self.request())
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        canonical = self.orphan_recovery_binding(
            self.root / "durable-proof-runtime-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group other"
        group = pickup._acquisition_groups(intent, request)[0]
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        successor_proof = {
            "legacy_registry_root": self.default_registry_binding["identity"][
                "registry_root"
            ],
            "legacy_registry_binding_sha256": self.default_registry_binding[
                "identity"
            ]["binding_sha256"],
            "canonical_registry_root": canonical["identity"]["registry_root"],
            "canonical_registry_binding_sha256": canonical["identity"][
                "binding_sha256"
            ],
            "canonical_registry_binding_identity": dict(canonical["identity"]),
            "canonical_source_commit": "2" * 40,
            "control_head": "3" * 40,
            "control_branch": "ops/bureau-control-main",
            "control_upstream": "origin/main",
            "ancestor_proven": True,
        }
        resource_db = self.root / "resources-successor-proof.sqlite3"
        with mock.patch.object(pickup.resources, "RESOURCE_DB", resource_db):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                original = pickup.resources.acquire_resources(
                    intent["lease_owner_id"],
                    [key],
                    purpose=purpose,
                    ttl_seconds=120,
                    metadata=group["metadata"],
                    nonconflict_proof=None,
                )["leases"][0]
            run_dir, acquisition = self.create_acquisition_journal(intent, original)
            self.write_registry_bound_request(run_dir, request)
            journal_identity = pickup._journal_run_identity(run_dir, intent)
            blocking = self.bound_coordinated_status(intent, blocking=True)
            blocking["lease"] = {
                "status": "active-binding-drift",
                "error": {
                    "code": "lease-expired",
                    "details": {
                        "resource_key": key,
                        "expires_at_unix": original["expires_at_unix"],
                    },
                },
            }
            real_rebind = pickup.resources.rebind_same_owner_resources
            observed_authority = []

            def rebind_after_authority(*args, **kwargs):
                intent_path = pickup._lease_repair_successor_proof_intent_path(
                    run_dir, intent
                )
                self.assertTrue(intent_path.exists())
                authority = json.loads(intent_path.read_text(encoding="utf-8"))
                content_paths = [
                    path
                    for path in run_dir.glob(
                        "lease-repair-registry-successor-proof-*.json"
                    )
                    if path != intent_path
                ]
                self.assertEqual(1, len(content_paths))
                self.assertEqual(
                    authority,
                    json.loads(content_paths[0].read_text(encoding="utf-8")),
                )
                self.assertEqual(successor_proof, authority["successor_proof"])
                self.assertEqual(
                    pickup._sha256(successor_proof),
                    authority["successor_proof_sha256"],
                )
                observed_authority.append(authority)
                return real_rebind(*args, **kwargs)

            with (
                mock.patch.object(
                    pickup, "_coordination_status", return_value=blocking
                ),
                mock.patch.object(pickup.resources, "_now", return_value=221),
                mock.patch.object(
                    pickup.bureau_leases,
                    "BUREAU_CONTROL_ROOT",
                    Path(successor_proof["legacy_registry_root"]),
                ),
                mock.patch.object(
                    pickup,
                    "_existing_assignment_repair_authority",
                    return_value=(
                        journal_identity,
                        external,
                        canonical,
                        successor_proof,
                    ),
                ),
                mock.patch.object(
                    pickup.resources,
                    "rebind_same_owner_resources",
                    side_effect=rebind_after_authority,
                ) as rebind,
                mock.patch.object(
                    pickup,
                    "_heartbeat_lease_repair",
                    side_effect=self.lease_repair_heartbeat_readback,
                ),
            ):
                self.assertIsNone(pickup.resources.inspect_resource(key))
                (
                    repaired,
                    effective_binding,
                    proof_obligation,
                ) = pickup._repair_existing_assignment_lease_binding(
                    blocking,
                    intent,
                    request,
                    acquisition,
                    run_dir,
                    self.default_registry_binding,
                    return_binding=True,
                )
                validated_repair = pickup._read_existing_assignment_lease_repair_obligation(
                    run_dir, intent, request, acquisition
                )
        self.assertTrue(repaired)
        self.assertEqual(canonical, effective_binding)
        self.assertEqual(1, rebind.call_count)
        self.assertEqual(1, len(observed_authority))
        self.assertIsNotNone(proof_obligation)
        self.assertEqual(successor_proof, proof_obligation["successor_proof"])
        receipt = pickup._read_bound_json(
            run_dir / "lease-reacquire.json", label="lease-reacquire"
        )
        self.assertEqual(
            proof_obligation["receipt_sha256"],
            receipt["registry_successor_proof_receipt_sha256"],
        )
        self.assertIsNotNone(validated_repair)
        self.assertEqual(receipt["receipt_sha256"], validated_repair[0]["receipt_sha256"])

    def test_existing_assignment_repair_replay_reports_historical_successor_proof_after_runtime_advance(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        self.write_registry_bound_request(run_dir, normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        historical_binding = self.orphan_recovery_binding(
            self.root / "historical-successor-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        current_binding = self.orphan_recovery_binding(
            self.root / "advanced-runtime-snapshot",
            "4" * 40,
            task,
            initiative,
        )
        successor_proof = {
            "legacy_registry_root": self.default_registry_binding["identity"][
                "registry_root"
            ],
            "legacy_registry_binding_sha256": self.default_registry_binding[
                "identity"
            ]["binding_sha256"],
            "canonical_registry_root": historical_binding["identity"][
                "registry_root"
            ],
            "canonical_registry_binding_sha256": historical_binding["identity"][
                "binding_sha256"
            ],
            "canonical_registry_binding_identity": dict(
                historical_binding["identity"]
            ),
            "canonical_source_commit": "2" * 40,
            "control_head": "3" * 40,
            "control_branch": "ops/bureau-control-main",
            "control_upstream": "origin/main",
            "ancestor_proven": True,
        }
        with mock.patch.object(
            pickup.bureau_leases,
            "BUREAU_CONTROL_ROOT",
            Path(successor_proof["legacy_registry_root"]),
        ):
            proof_obligation = (
                pickup._persist_lease_repair_successor_proof_obligation(
                    run_dir, intent, journal_identity, successor_proof
                )
            )
        receipt = {
            "receipt_sha256": "a" * 64,
            "registry_successor_proof_receipt_sha256": proof_obligation[
                "receipt_sha256"
            ],
        }
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau_leases,
                "BUREAU_CONTROL_ROOT",
                Path(successor_proof["legacy_registry_root"]),
            ),
            mock.patch.object(
                pickup, "_recover_orphaned_journal_before_claim", return_value=None
            ),
            mock.patch.object(pickup.bureau, "_invoke_bureau", return_value=existing),
            mock.patch.object(
                pickup,
                "_read_existing_assignment_lease_repair_obligation",
                return_value=(receipt, journal_identity, external),
            ),
            mock.patch.object(
                pickup, "_canonical_registry_binding", return_value=current_binding
            ),
            mock.patch.object(
                pickup,
                "_existing_assignment_repair_revision_binding",
                side_effect=AssertionError(
                    "historical control-root successor proof must not be recomputed"
                ),
            ) as legacy_reproof,
            mock.patch.object(
                pickup, "_current_registry_revision_proof", return_value={}
            ) as revision_proof,
            mock.patch.object(
                pickup,
                "_read_lease_repair_activity_status",
                return_value=coordinated,
            ) as read_status,
            mock.patch.object(
                pickup,
                "_validate_lease_repair_activity_status",
                return_value=coordinated,
            ),
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        legacy_reproof.assert_not_called()
        revision_proof.assert_called_once_with(
            current_binding,
            intent,
            coordination_root=normalized["coordination_root"],
        )
        read_status.assert_called_once()
        self.assertEqual(current_binding, read_status.call_args.args[2])
        self.assertNotEqual(
            historical_binding["identity"]["binding_sha256"],
            current_binding["identity"]["binding_sha256"],
        )
        self.assertEqual(
            historical_binding["identity"]["binding_sha256"],
            result["registry_binding_sha256"],
        )
        self.assertEqual(
            "canonical-registry-binding", result["registry_binding_kind"]
        )
        self.assertEqual(
            "existing-assignment-repair-canonical-successor",
            result["registry_binding_source"],
        )
        self.assertEqual(successor_proof, result["registry_successor_proof"])
        self.assertEqual(
            pickup._sha256(successor_proof),
            result["registry_successor_proof_sha256"],
        )
        self.assertEqual(
            proof_obligation["receipt_sha256"],
            result["registry_successor_proof_receipt_sha256"],
        )
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )

    def test_existing_assignment_retry_recovers_pre_effect_successor_proof_without_repair_receipt(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        self.write_registry_bound_request(run_dir, normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        historical_binding = self.orphan_recovery_binding(
            self.root / "interrupted-historical-successor-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        current_binding = self.orphan_recovery_binding(
            self.root / "interrupted-advanced-runtime-snapshot",
            "4" * 40,
            task,
            initiative,
        )
        successor_proof = {
            "legacy_registry_root": self.default_registry_binding["identity"][
                "registry_root"
            ],
            "legacy_registry_binding_sha256": self.default_registry_binding[
                "identity"
            ]["binding_sha256"],
            "canonical_registry_root": historical_binding["identity"][
                "registry_root"
            ],
            "canonical_registry_binding_sha256": historical_binding["identity"][
                "binding_sha256"
            ],
            "canonical_registry_binding_identity": dict(
                historical_binding["identity"]
            ),
            "canonical_source_commit": "2" * 40,
            "control_head": "3" * 40,
            "control_branch": "ops/bureau-control-main",
            "control_upstream": "origin/main",
            "ancestor_proven": True,
        }
        with mock.patch.object(
            pickup.bureau_leases,
            "BUREAU_CONTROL_ROOT",
            Path(successor_proof["legacy_registry_root"]),
        ):
            proof_obligation = (
                pickup._persist_lease_repair_successor_proof_obligation(
                    run_dir, intent, journal_identity, successor_proof
                )
            )
            self.assertIsNone(
                pickup._read_existing_assignment_lease_repair_obligation(
                    run_dir, intent, normalized, acquisition
                )
            )
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau_leases,
                "BUREAU_CONTROL_ROOT",
                Path(successor_proof["legacy_registry_root"]),
            ),
            mock.patch.object(
                pickup, "_recover_orphaned_journal_before_claim", return_value=None
            ),
            mock.patch.object(pickup.bureau, "_invoke_bureau", return_value=existing),
            mock.patch.object(
                pickup, "_canonical_registry_binding", return_value=current_binding
            ) as current_runtime,
            mock.patch.object(
                pickup, "_coordination_status", return_value=coordinated
            ) as read_status,
            mock.patch.object(
                pickup,
                "_existing_assignment_repair_revision_binding",
                side_effect=AssertionError(
                    "interrupted repair must recover the historical successor proof"
                ),
            ) as legacy_reproof,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        current_runtime.assert_called_once()
        read_status.assert_called_once()
        legacy_reproof.assert_not_called()
        self.assertNotEqual(
            historical_binding["identity"]["binding_sha256"],
            current_binding["identity"]["binding_sha256"],
        )
        self.assertEqual(
            historical_binding["identity"]["binding_sha256"],
            result["registry_binding_sha256"],
        )
        self.assertEqual(
            "existing-assignment-repair-canonical-successor",
            result["registry_binding_source"],
        )
        self.assertEqual(successor_proof, result["registry_successor_proof"])
        self.assertEqual(
            proof_obligation["receipt_sha256"],
            result["registry_successor_proof_receipt_sha256"],
        )

    def test_existing_assignment_partial_multigroup_retry_reuses_recovered_successor_authority(self) -> None:
        repo_key = "repo:/tmp/recovered-partial-repository"
        path_key = "path:/tmp/recovered-partial-path"
        intent = self.intent(sorted([repo_key, path_key]))
        scope = {
            "schema_version": 1,
            "repository": "/tmp/recovered-partial-repository",
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-recovered-partial",
            "worktree": "/tmp/recovered-partial-repository",
            "effects": ["read"],
            "paths": [],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        request = pickup._normalize_request(
            self.request(
                create_workspace=False,
                repository_scope_manifests={repo_key: scope},
            )
        )
        groups = pickup._acquisition_groups(intent, request)
        self.assertEqual(2, len(groups))
        originals = []
        for group in groups:
            _metadata_json, metadata_sha256 = pickup.resources._metadata(
                group["metadata"]
            )
            purpose = (
                f"Bureau coordinated pickup {intent['run_id']} group {group['name']}"
            )
            for key in group["resource_keys"]:
                original = self.lease(
                    key, intent["lease_owner_id"], metadata_sha256
                )
                original["purpose"] = purpose
                originals.append(original)
        acquisition = {
            "schema_version": 1,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"],
            "leases": originals,
            "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        run_dir = pickup._run_directory(intent["run_id"])
        self.write_commit_result_journal(intent, run_dir)
        self.write_registry_bound_request(run_dir, request)
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        historical_binding = self.orphan_recovery_binding(
            self.root / "partial-repair-historical-successor-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        advanced_binding = self.orphan_recovery_binding(
            self.root / "partial-repair-advanced-runtime-snapshot",
            "4" * 40,
            task,
            initiative,
        )
        successor_proof = {
            "legacy_registry_root": self.default_registry_binding["identity"][
                "registry_root"
            ],
            "legacy_registry_binding_sha256": self.default_registry_binding[
                "identity"
            ]["binding_sha256"],
            "canonical_registry_root": historical_binding["identity"][
                "registry_root"
            ],
            "canonical_registry_binding_sha256": historical_binding["identity"][
                "binding_sha256"
            ],
            "canonical_registry_binding_identity": dict(
                historical_binding["identity"]
            ),
            "canonical_source_commit": "2" * 40,
            "control_head": "3" * 40,
            "control_branch": "ops/bureau-control-main",
            "control_upstream": "origin/main",
            "ancestor_proven": True,
        }
        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {
                "code": "lease-resources-missing",
                "details": {"missing": [groups[1]["resource_keys"][0]]},
            },
        }
        resource_db = self.root / "resources-partial-successor-retry.sqlite3"
        with mock.patch.object(pickup.resources, "RESOURCE_DB", resource_db):
            first_group = groups[0]
            first_key = first_group["resource_keys"][0]
            first_purpose = (
                f"Bureau coordinated pickup {intent['run_id']} group {first_group['name']}"
            )
            with mock.patch.object(pickup.resources, "_now", return_value=200):
                first_live = pickup.resources.acquire_resources(
                    intent["lease_owner_id"],
                    [first_key],
                    purpose=first_purpose,
                    ttl_seconds=first_group["ttl_seconds"],
                    metadata=first_group["metadata"],
                    nonconflict_proof=first_group["nonconflict_proof"],
                )["leases"][0]
            with mock.patch.object(
                pickup.bureau_leases,
                "BUREAU_CONTROL_ROOT",
                Path(successor_proof["legacy_registry_root"]),
            ):
                proof_obligation = (
                    pickup._persist_lease_repair_successor_proof_obligation(
                        run_dir, intent, journal_identity, successor_proof
                    )
                )
            current_control = {
                "status": "current",
                "control_root": successor_proof["legacy_registry_root"],
                "branch": successor_proof["control_branch"],
                "upstream": successor_proof["control_upstream"],
                "head": "5" * 40,
            }
            with (
                mock.patch.object(
                    pickup, "_coordination_status", return_value=blocking
                ),
                mock.patch.object(pickup.resources, "_now", return_value=250),
                mock.patch.object(
                    pickup.bureau_leases,
                    "BUREAU_CONTROL_ROOT",
                    Path(successor_proof["legacy_registry_root"]),
                ),
                mock.patch.object(
                    pickup.bureau_leases,
                    "inspect_bureau_control_checkout",
                    return_value=current_control,
                ),
                mock.patch.object(
                    pickup.bureau, "_git_identity_lines", return_value=[]
                ) as ancestry,
                mock.patch.object(
                    pickup, "_current_registry_revision_proof", return_value={}
                ),
                mock.patch.object(
                    pickup, "_canonical_registry_binding", return_value=advanced_binding
                ) as current_runtime,
                mock.patch.object(
                    pickup,
                    "_persist_lease_repair_successor_proof_obligation",
                    side_effect=AssertionError(
                        "recovered proof must be reused instead of rewritten"
                    ),
                ) as repersist,
                mock.patch.object(
                    pickup,
                    "_heartbeat_lease_repair",
                    side_effect=self.lease_repair_heartbeat_readback,
                ),
                mock.patch.object(
                    pickup.operator, "_require_operator_mutation", return_value=None
                ),
            ):
                (
                    repaired,
                    effective_binding,
                    returned_proof_obligation,
                ) = pickup._repair_existing_assignment_lease_binding(
                    blocking,
                    intent,
                    request,
                    acquisition,
                    run_dir,
                    self.default_registry_binding,
                    return_binding=True,
                    recovered_successor_proof_obligation=proof_obligation,
                )
                second_key = groups[1]["resource_keys"][0]
                second_live = pickup.resources.inspect_resource(second_key)
                first_after = pickup.resources.inspect_resource(first_key)
        self.assertTrue(repaired)
        self.assertEqual(historical_binding, effective_binding)
        self.assertEqual(proof_obligation, returned_proof_obligation)
        self.assertIsNotNone(second_live)
        self.assertEqual(intent["lease_owner_id"], second_live["owner_id"])
        self.assertEqual(first_live, first_after)
        current_runtime.assert_not_called()
        repersist.assert_not_called()
        ancestry.assert_called_once()
        ancestry_args = ancestry.call_args.args
        self.assertEqual("merge-base", ancestry_args[1])
        self.assertEqual("--is-ancestor", ancestry_args[2])
        self.assertEqual("2" * 40, ancestry_args[3])
        self.assertEqual("5" * 40, ancestry_args[4])
        receipt = pickup._read_bound_json(
            run_dir / "lease-reacquire.json", label="lease-reacquire"
        )
        self.assertEqual(
            proof_obligation["receipt_sha256"],
            receipt["registry_successor_proof_receipt_sha256"],
        )
        self.assertEqual([second_key], receipt["resource_keys"])

    def test_existing_assignment_repair_obligation_replay_uses_proven_binding(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        request_before = (run_dir / "request.json").read_bytes()
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        receipt = {"receipt_sha256": "a" * 64}
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        canonical = self.orphan_recovery_binding(
            self.root / "replay-runtime-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=existing
            ),
            mock.patch.object(
                pickup,
                "_read_existing_assignment_lease_repair_obligation",
                return_value=(receipt, journal_identity, external),
            ),
            mock.patch.object(
                pickup,
                "_existing_assignment_repair_revision_binding",
                return_value=canonical,
            ) as select_binding,
            mock.patch.object(
                pickup, "_current_registry_revision_proof", return_value={}
            ) as revision_proof,
            mock.patch.object(
                pickup,
                "_read_lease_repair_activity_status",
                return_value=coordinated,
            ) as read_status,
            mock.patch.object(
                pickup,
                "_validate_lease_repair_activity_status",
                return_value=coordinated,
            ),
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("existing-assignment", result["status"])
        select_binding.assert_called_once_with(self.default_registry_binding)
        revision_proof.assert_called_once_with(
            canonical,
            intent,
            coordination_root=normalized["coordination_root"],
        )
        read_status.assert_called_once()
        read_args = read_status.call_args.args
        self.assertEqual(canonical, read_args[2])
        self.assertEqual(
            canonical["identity"]["registry_root"], read_args[1]["registry_root"]
        )
        self.assertEqual(request_before, (run_dir / "request.json").read_bytes())
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )
        self.assertEqual(
            canonical["identity"]["binding_sha256"],
            result["registry_binding_sha256"],
        )
        self.assertEqual(
            "canonical-registry-binding", result["registry_binding_kind"]
        )
        self.assertEqual(
            "existing-assignment-repair-canonical-successor",
            result["registry_binding_source"],
        )

    def test_existing_assignment_repair_obligation_replay_rejects_current_task_drift(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _acquisition = self.create_acquisition_journal(intent, lease)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        request_before = (run_dir / "request.json").read_bytes()
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        receipt = {"receipt_sha256": "a" * 64}
        task, initiative, _unused_intent = self.orphan_recovery_documents()
        canonical = self.orphan_recovery_binding(
            self.root / "replay-drift-runtime-snapshot",
            "2" * 40,
            task,
            initiative,
        )
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=existing
            ),
            mock.patch.object(
                pickup,
                "_read_existing_assignment_lease_repair_obligation",
                return_value=(receipt, journal_identity, external),
            ),
            mock.patch.object(
                pickup,
                "_existing_assignment_repair_revision_binding",
                return_value=canonical,
            ),
            mock.patch.object(
                pickup,
                "_current_registry_revision_proof",
                side_effect=pickup.BureauPickupError("orphan-recovery-task-drift"),
            ) as revision_proof,
            mock.patch.object(
                pickup, "_read_lease_repair_activity_status"
            ) as read_status,
            self.assertRaises(pickup.BureauPickupError) as raised,
        ):
            pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("orphan-recovery-task-drift", raised.exception.code)
        revision_proof.assert_called_once_with(
            canonical,
            intent,
            coordination_root=normalized["coordination_root"],
        )
        read_status.assert_not_called()
        self.assertEqual(request_before, (run_dir / "request.json").read_bytes())

    def test_persisted_resource_lease_uses_stable_readonly_store(self) -> None:
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group other"
        request = pickup._normalize_request(self.request())
        group = pickup._acquisition_groups(intent, request)[0]
        resource_db = self.root / "resources-history-read.sqlite3"
        with mock.patch.object(pickup.resources, "RESOURCE_DB", resource_db):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                original = pickup.resources.acquire_resources(
                    intent["lease_owner_id"],
                    [key],
                    purpose=purpose,
                    ttl_seconds=120,
                    metadata=group["metadata"],
                    nonconflict_proof=None,
                )["leases"][0]
            with mock.patch.object(
                pickup.resources,
                "_resource_inventory_readonly_sqlite",
                side_effect=AssertionError("schema inventory is not lease readback"),
            ) as inventory:
                observed = pickup._persisted_resource_lease(key)
        inventory.assert_not_called()
        self.assertEqual(key, observed["resource_key"])
        self.assertEqual(intent["lease_owner_id"], observed["owner_id"])
        self.assertEqual(purpose, observed["purpose"])
        self.assertEqual(original["metadata_sha256"], observed["metadata_sha256"])
        self.assertEqual(original["expires_at_unix"], observed["expires_at_unix"])

    def test_expired_recovery_cas_rejects_concurrent_foreign_takeover(self) -> None:
        request = pickup._normalize_request(self.request())
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group other"
        group = pickup._acquisition_groups(intent, request)[0]
        resource_db = self.root / "resources-race.sqlite3"
        with mock.patch.object(pickup.resources, "RESOURCE_DB", resource_db):
            with mock.patch.object(pickup.resources, "_now", return_value=100):
                original = pickup.resources.acquire_resources(
                    intent["lease_owner_id"],
                    [key],
                    purpose=purpose,
                    ttl_seconds=120,
                    metadata=group["metadata"],
                    nonconflict_proof=None,
                )["leases"][0]
            run_dir, acquisition = self.create_acquisition_journal(intent, original)
            blocking = self.bound_coordinated_status(intent, blocking=True)
            blocking["lease"] = {
                "status": "active-binding-drift",
                "error": {
                    "code": "lease-expired",
                    "details": {
                        "resource_key": key,
                        "expires_at_unix": original["expires_at_unix"],
                    },
                },
            }
            real_history = pickup._persisted_resource_lease

            def history_then_foreign_takeover(resource_key):
                history = real_history(resource_key)
                with pickup.resources._database() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    connection.execute(
                        "UPDATE leases SET owner_id=? WHERE resource_key=?",
                        ("bureau-run:concurrent-foreign", resource_key),
                    )
                    connection.commit()
                return history

            with (
                mock.patch.object(pickup.resources, "_now", return_value=221),
                mock.patch.object(
                    pickup,
                    "_persisted_resource_lease",
                    side_effect=history_then_foreign_takeover,
                ),
                mock.patch.object(
                    pickup.resources,
                    "rebind_same_owner_resources",
                    wraps=pickup.resources.rebind_same_owner_resources,
                ) as rebind,
                mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            ):
                with self.assertRaises(pickup.BureauPickupError) as raised:
                    pickup._repair_existing_assignment_lease_binding(
                        blocking, intent, request, acquisition, run_dir,
                        self.default_registry_binding,
                    )
                with pickup.resources._resource_readonly_sqlite(resource_db) as connection:
                    persisted_owner = connection.execute(
                        "SELECT owner_id FROM leases WHERE resource_key=?", (key,)
                    ).fetchone()[0]
        self.assertEqual(
            "existing-assignment-lease-reacquire-failed", raised.exception.code
        )
        self.assertEqual("ResourceConflict", raised.exception.details["error_type"])
        self.assertIsNone(raised.exception.details["cause_code"])
        self.assertEqual("bureau-run:concurrent-foreign", persisted_owner)
        rebind.assert_called_once()
        acquire.assert_not_called()
        self.assertFalse((run_dir / "lease-reacquire.json").exists())

    def test_multigroup_lease_repair_reacquires_all_groups(self) -> None:
        repo_key = "repo:/tmp/repository"
        path_key = "path:/tmp/pickup-test"
        intent = self.intent([repo_key, path_key])
        scope = {
            "schema_version": 1,
            "repository": "/tmp/repository",
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-branch",
            "worktree": "/tmp/repository",
            "effects": ["read"],
            "paths": [],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        request = pickup._normalize_request(
            self.request(
                create_workspace=False,
                repository_scope_manifests={repo_key: scope},
            )
        )
        groups = pickup._acquisition_groups(intent, request)
        originals = []
        reacquired_results = []
        for group in groups:
            _metadata_json, metadata_sha256 = pickup.resources._metadata(
                group["metadata"]
            )
            leases = []
            purpose = (
                f"Bureau coordinated pickup {intent['run_id']} group {group['name']}"
            )
            for key in group["resource_keys"]:
                original = self.lease(key, intent["lease_owner_id"], metadata_sha256)
                original["purpose"] = purpose
                originals.append(original)
                leases.append(
                    {
                        **original,
                        "acquired_at_unix": original["expires_at_unix"] + 1,
                        "updated_at_unix": original["expires_at_unix"] + 1,
                        "expires_at_unix": original["expires_at_unix"] + 301,
                    }
                )
            reacquired_results.append(
                {
                    "owner_id": intent["lease_owner_id"],
                    "leases": leases,
                    "preserved": [],
                }
            )
        reacquired_by_key = {
            lease["resource_key"]: lease
            for result in reacquired_results
            for lease in result["leases"]
        }
        acquisition = {
            "schema_version": 1,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"],
            "leases": originals,
            "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        run_dir = pickup._run_directory(intent["run_id"])
        self.write_commit_result_journal(intent, run_dir)
        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {
                "code": "lease-resources-missing",
                "details": {"missing": intent["required_resource_keys"]},
            },
        }
        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=(
                    [None] * len(intent["required_resource_keys"])
                    + [reacquired_by_key[key] for key in intent["required_resource_keys"]]
                ),
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                side_effect=reacquired_results,
            ) as acquire,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            repaired = pickup._repair_existing_assignment_lease_binding(
                blocking, intent, request, acquisition, run_dir,
                self.default_registry_binding,
            )
        self.assertTrue(repaired)
        self.assertEqual(2, acquire.call_count)
        release.assert_not_called()
        receipt = json.loads((run_dir / "lease-reacquire.json").read_text())
        self.assertEqual(2, len(receipt["groups"]))
        self.assertEqual(intent["required_resource_keys"], receipt["resource_keys"])

    def test_multigroup_lease_reacquire_compensates_completed_groups(self) -> None:
        repo_key = "repo:/tmp/repository"
        path_key = "path:/tmp/pickup-test"
        intent = self.intent([repo_key, path_key])
        scope = {
            "schema_version": 1,
            "repository": "/tmp/repository",
            "task_id": intent["task_id"],
            "base_head": "a" * 40,
            "head": "a" * 40,
            "branch": "test-branch",
            "worktree": "/tmp/repository",
            "effects": ["read"],
            "paths": [],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        request = pickup._normalize_request(
            self.request(
                create_workspace=False,
                repository_scope_manifests={repo_key: scope},
            )
        )
        groups = pickup._acquisition_groups(intent, request)
        originals = []
        first_result = None
        for group in groups:
            _metadata_json, metadata_sha256 = pickup.resources._metadata(
                group["metadata"]
            )
            purpose = (
                f"Bureau coordinated pickup {intent['run_id']} group {group['name']}"
            )
            group_leases = []
            for key in group["resource_keys"]:
                original = self.lease(key, intent["lease_owner_id"], metadata_sha256)
                original["purpose"] = purpose
                originals.append(original)
                group_leases.append({**original})
            if first_result is None:
                first_result = {
                    "owner_id": intent["lease_owner_id"],
                    "leases": group_leases,
                    "preserved": [],
                }
        acquisition = {
            "schema_version": 1,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": intent["required_resource_keys"],
            "leases": originals,
            "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        run_dir = pickup._run_directory(intent["run_id"])
        self.write_commit_result_journal(intent, run_dir)
        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {
                "code": "lease-resources-missing",
                "details": {"missing": intent["required_resource_keys"]},
            },
        }
        with (
            mock.patch.object(pickup.resources, "inspect_resource", return_value=None),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                side_effect=[first_result, RuntimeError("second group blocked")],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": first_result["leases"]},
            ) as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "existing-assignment-lease-reacquire-failed",
            ):
                pickup._repair_existing_assignment_lease_binding(
                    blocking, intent, request, acquisition, run_dir,
                    self.default_registry_binding,
                )
        release.assert_called_once_with(
            intent["lease_owner_id"], groups[0]["resource_keys"]
        )

    def test_existing_assignment_reacquires_missing_multigroup_leases(self) -> None:
        repo_key = "repo:/tmp/repository"
        path_key = "path:/tmp/pickup-test"
        keys = sorted([repo_key, path_key])
        intent = self.intent(keys)
        scope = {
            "schema_version": 1,
            "repository": "/tmp/repository",
            "worktree": "/tmp/repository",
            "branch": "fix/test",
            "base_head": "1" * 40,
            "head": "1" * 40,
            "task_id": intent["task_id"],
            "effects": ["read"],
            "paths": [],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        request = self.request(
            create_workspace=False,
            repository_scope_manifests={repo_key: scope},
        )
        normalized = pickup._normalize_request(request)
        run_dir = pickup._run_directory(intent["run_id"])
        originals = []
        for key, group_name, metadata in (
            (repo_key, repo_key, "a" * 64),
            (path_key, "other", "b" * 64),
        ):
            lease = self.lease(key, intent["lease_owner_id"], metadata)
            lease["purpose"] = (
                f"Bureau coordinated pickup {intent['run_id']} group {group_name}"
            )
            originals.append(lease)
        acquisition = {
            "schema_version": 1,
            "owner_id": intent["lease_owner_id"],
            "task_id": intent["task_id"],
            "run_id": intent["run_id"],
            "claim_intent_sha256": intent["intent_sha256"],
            "resource_keys": keys,
            "leases": originals,
            "groups": [],
        }
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        pickup._write_bound_json(run_dir / "acquisition.json", acquisition)
        self.write_commit_result_journal(intent, run_dir)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {
                "code": "lease-resources-missing",
                "details": {"missing": keys},
            },
        }
        reacquired = []
        for original in originals:
            reacquired.append(
                {
                    **original,
                    "acquired_at_unix": original["expires_at_unix"] + 1,
                    "updated_at_unix": original["expires_at_unix"] + 1,
                    "expires_at_unix": original["expires_at_unix"] + 301,
                }
            )
        by_key = {item["resource_key"]: item for item in reacquired}
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[existing, blocking, self.coordinated_status(intent)],
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[None] * len(keys) + [by_key[key] for key in keys],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                side_effect=[
                    {
                        "owner_id": intent["lease_owner_id"],
                        "leases": [by_key[repo_key]],
                    },
                    {
                        "owner_id": intent["lease_owner_id"],
                        "leases": [by_key[path_key]],
                    },
                ],
            ) as acquire,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(2, acquire.call_count)
        release.assert_not_called()
        receipt = pickup._read_bound_json(
            run_dir / "lease-reacquire.json", label="lease reacquire"
        )
        self.assertEqual(keys, receipt["resource_keys"])
        self.assertEqual(
            [repo_key, "other"], [item["group"] for item in receipt["groups"]]
        )

    def test_runtime_drift_retry_replays_exact_journal_and_reacquires_missing_lease(
        self,
    ) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group other"
        original = self.lease(key, intent["lease_owner_id"])
        original["purpose"] = purpose
        run_dir, acquisition = self.create_acquisition_journal(intent, original)
        self.write_registry_bound_request(run_dir, normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        runtime_drift = {
            "status": "stale-runtime-blocked",
            "code": "stale-runtime-blocked",
            "runtime_identity": {
                "compatibility": {
                    "status": "incompatible",
                    "reason_codes": ["missing-runtime-capabilities"],
                    "mutation_allowed": False,
                }
            },
        }
        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {
                "code": "lease-resources-missing",
                "details": {"missing": [key]},
            },
        }
        reacquired = {
            **original,
            "acquired_at_unix": original["expires_at_unix"] + 1,
            "updated_at_unix": original["expires_at_unix"] + 1,
            "expires_at_unix": original["expires_at_unix"] + 301,
        }
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[runtime_drift, blocking, coordinated],
            ) as invoke,
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[None, reacquired],
            ),
            mock.patch.object(
                pickup.resources,
                "acquire_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "leases": [reacquired],
                },
            ) as acquire,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )
        self.assertEqual(2, invoke.call_count)
        self.assertIn("claim-intent", invoke.call_args_list[0].args[0])
        self.assertIn("claim-coordination-status", invoke.call_args_list[1].args[0])
        acquire.assert_called_once()
        release.assert_not_called()
        self.assertTrue((run_dir / "lease-reacquire.json").is_file())

    def test_runtime_drift_retry_skips_stale_missing_registry_root_journal(self,
    ) -> None:
        request = self.request(registry_root=str(self.registry_root))
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        self.write_registry_bound_request(run_dir, normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)

        stale_root = self.root / "stale-registry-root"
        stale_root.mkdir()
        stale_request = pickup._normalize_request(
            self.request(registry_root=str(stale_root))
        )
        stale_binding = pickup._explicit_registry_binding(str(stale_root))
        stale_intent = {
            **intent,
            "run_id": "BUR-RUN-20260725T120000Z-1111111111",
            "lease_owner_id": "bureau-run:BUR-RUN-20260725T120000Z-1111111111",
            "intent_sha256": "5" * 64,
        }
        stale_run_dir = pickup._run_directory(stale_intent["run_id"])
        self.write_registry_bound_request(
            stale_run_dir, stale_request, stale_binding
        )
        stale_root.rmdir()

        runtime_drift = {
            "status": "stale-runtime-blocked",
            "code": "stale-runtime-blocked",
            "runtime_identity": {
                "compatibility": {
                    "status": "incompatible",
                    "reason_codes": ["missing-runtime-capabilities"],
                    "mutation_allowed": False,
                }
            },
        }
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[runtime_drift, coordinated],
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )
        self.assertEqual(2, invoke.call_count)
        acquire.assert_not_called()

    def test_missing_explicit_registry_root_is_rejected_before_any_effect(self) -> None:
        missing = self.root / "missing-explicit-registry"
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                ValueError, "registry_root must resolve to an existing directory"
            ):
                pickup.grabowski_bureau_pickup_execute(
                    self.request(registry_root=str(missing))
                )
        invoke.assert_not_called()
        acquire.assert_not_called()

    def test_request_binding_mismatch_replays_exact_journal(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        self.write_registry_bound_request(run_dir, normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        request_mismatch = {
            "status": "failed",
            "code": "state-error",
            "detail": (
                "request binding mismatch for existing assignment "
                f"{intent['task_id']}: expected={'a' * 64} actual={'b' * 64}"
            ),
        }
        coordinated = self.coordinated_status(intent)
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[request_mismatch, coordinated],
            ) as invoke,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )
        self.assertEqual(2, invoke.call_count)
        self.assertIn("claim-intent", invoke.call_args_list[0].args[0])
        self.assertIn("claim-coordination-status", invoke.call_args_list[1].args[0])
        acquire.assert_not_called()

    def test_request_binding_mismatch_rejects_nonmatching_journal(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _acquisition = self.create_acquisition_journal(intent, lease)
        normalized["capabilities"] = ["different-capability"]
        self.write_registry_bound_request(run_dir, normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        request_mismatch = {
            "status": "failed",
            "code": "state-error",
            "detail": (
                "request binding mismatch for existing assignment "
                f"{intent['task_id']}: expected={'a' * 64} actual={'b' * 64}"
            ),
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=request_mismatch
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "claim-intent-state-error"
            ):
                pickup.grabowski_bureau_pickup_execute(request)
        acquire.assert_not_called()

    def test_existing_assignment_rejects_self_consistent_misbound_acquisition(
        self,
    ) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        acquisition["task_id"] = "OTHER-TASK"
        acquisition.pop("acquisition_sha256")
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        (run_dir / "acquisition.json").write_text(
            json.dumps(acquisition), encoding="utf-8"
        )
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[existing, self.coordinated_status(intent)],
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "claim-readback-acquisition-binding-mismatch",
            ):
                pickup.grabowski_bureau_pickup_execute(request)
        acquire.assert_not_called()
        release.assert_not_called()

    def test_existing_terminal_assignment_accepts_bound_terminal_readback(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        existing = {
            "status": "existing-terminal",
            "run": {"run_id": intent["run_id"], "state": "failed"},
            "envelope": {"claim_intent": intent},
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[existing, self.coordinated_status(intent, state="failed")],
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("existing-terminal", result["status"])
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )
        acquire.assert_not_called()
        release.assert_not_called()

    def test_existing_assignment_with_blocking_drift_retains_leases(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, _acquisition = self.create_acquisition_journal(intent, lease)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    existing,
                    self.bound_coordinated_status(intent, blocking=True),
                ],
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "claim-readback-blocking-or-incomplete",
            ):
                pickup.grabowski_bureau_pickup_execute(request)
        acquire.assert_not_called()
        release.assert_not_called()

    def test_existing_assignment_repairs_same_owner_lease_binding_drift(self) -> None:
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        original = self.lease(key, intent["lease_owner_id"])
        original["purpose"] = (
            f"Bureau coordinated pickup {intent['run_id']} group other"
        )
        run_dir, acquisition = self.create_acquisition_journal(intent, original)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {"code": "lease-metadata-binding-mismatch"},
        }
        reacquired_at = original["expires_at_unix"] + 1
        drifted = {
            **original,
            "purpose": "Resume existing Bureau task without claim binding",
            "acquired_at_unix": reacquired_at,
            "updated_at_unix": reacquired_at,
            "expires_at_unix": reacquired_at + 300,
            "metadata_sha256": "9" * 64,
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[existing, blocking, self.coordinated_status(intent)],
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=drifted
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "resource_keys": intent["required_resource_keys"],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [original],
                },
            ) as rebind,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )
        rebind.assert_called_once()
        acquire.assert_not_called()
        release.assert_not_called()

    def test_existing_assignment_without_own_journal_fails_closed(self) -> None:
        intent = self.intent()
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=existing
            ),
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            with self.assertRaisesRegex(pickup.BureauPickupError, "request-missing"):
                pickup.grabowski_bureau_pickup_execute(self.request())
        acquire.assert_not_called()

    def test_legacy_existing_assignment_retry_uses_same_default_state(self) -> None:
        request = self.request()
        intent = self.intent()
        run_dir = pickup._run_directory(intent["run_id"])
        legacy_request = pickup._normalize_request(request)
        legacy_request.pop("coordination_root")
        pickup._write_bound_json(run_dir / "request.json", legacy_request)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        _run_dir, acquisition = self.create_acquisition_journal(
            intent, self.lease(intent["required_resource_keys"][0], intent["lease_owner_id"]),
        )
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        coordinated = self.coordinated_status(intent)
        with mock.patch.object(
            pickup.bureau, "_invoke_bureau", side_effect=[existing, coordinated]
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)
        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(
            acquisition["acquisition_sha256"], result["acquisition_sha256"]
        )

    def test_legacy_existing_assignment_retry_fails_after_configured_cutover(
        self,
    ) -> None:
        request = self.request()
        intent = self.intent()
        run_dir = pickup._run_directory(intent["run_id"])
        legacy_request = pickup._normalize_request(request)
        legacy_request.pop("coordination_root")
        pickup._write_bound_json(run_dir / "request.json", legacy_request)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        self.create_acquisition_journal(
            intent, self.lease(intent["required_resource_keys"][0], intent["lease_owner_id"]),
        )
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        with (
            mock.patch.object(
                pickup, "COORDINATION_ROOT", self.root / "custom-state"
            ),
            mock.patch.object(pickup.bureau, "_invoke_bureau", return_value=existing),
        ):
            with self.assertRaisesRegex(
                pickup.BureauPickupError,
                "legacy-assignment-retry-requires-status",
            ):
                pickup.grabowski_bureau_pickup_execute(request)

    def test_status_uses_journal_bound_coordination_root(self) -> None:
        intent = self.intent()
        normalized = pickup._normalize_request(self.request())
        run_dir = pickup._run_directory(intent["run_id"])
        self.write_registry_bound_request(run_dir, normalized)
        with mock.patch.object(
            pickup.bureau,
            "_invoke_bureau",
            return_value={"status": "coordinated"},
        ) as invoke:
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        argv = invoke.call_args.args[0]
        self.assertEqual(
            normalized["coordination_root"], argv[argv.index("--state-root") + 1]
        )
        self.assertEqual("journal-bound", result["root_binding_source"])
        self.assertEqual(normalized["coordination_root"], result["coordination_root"])

    def test_journal_bound_status_rejects_registry_tree_drift(self) -> None:
        intent = self.intent()
        managed, tracked = self.managed_registry_fixture()
        with (
            mock.patch.object(
                pickup.bureau, "_managed_runtime_binding", return_value=managed
            ),
            mock.patch.object(pickup.bureau, "_assert_managed_runtime_unchanged"),
        ):
            binding = REAL_CANONICAL_REGISTRY_BINDING()
        request = pickup._normalize_request(
            self.request(registry_root=str(self.registry_root))
        )
        run_dir = pickup._run_directory(intent["run_id"])
        self.write_registry_bound_request(run_dir, request, binding)
        tracked.write_text('{"queue":["drift"]}\n', encoding="utf-8")
        with mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke:
            with self.assertRaisesRegex(
                pickup.BureauPickupError, "canonical-registry-tree-drift"
            ):
                pickup.grabowski_bureau_pickup_status(intent["run_id"])
        invoke.assert_not_called()

    def test_journal_bound_status_survives_configured_root_change(self) -> None:
        intent = self.intent()
        request = pickup._normalize_request(self.request())
        run_dir = pickup._run_directory(intent["run_id"])
        self.write_registry_bound_request(run_dir, request)
        with (
            mock.patch.object(
                pickup, "COORDINATION_ROOT", self.root / "new-configured-state"
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={"status": "coordinated"},
            ) as invoke,
        ):
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        argv = invoke.call_args.args[0]
        self.assertEqual(
            request["coordination_root"], argv[argv.index("--state-root") + 1]
        )
        self.assertEqual("journal-bound", result["root_binding_source"])
        self.assertEqual(request["coordination_root"], result["coordination_root"])

    def test_legacy_journal_status_uses_implicit_bureau_state(self) -> None:
        intent = self.intent()
        legacy_request = pickup._normalize_request(self.request())
        legacy_request.pop("coordination_root")
        run_dir = pickup._run_directory(intent["run_id"])
        pickup._write_bound_json(run_dir / "request.json", legacy_request)
        with mock.patch.object(
            pickup.bureau,
            "_invoke_bureau",
            return_value={"status": "coordinated"},
        ) as invoke:
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        self.assertNotIn("--state-root", invoke.call_args.args[0])
        self.assertIsNone(result["coordination_root"])
        self.assertEqual("legacy-journal-implicit-state", result["root_binding_source"])

    def test_status_without_journal_falls_back_only_after_unknown_run(self) -> None:
        intent = self.intent()
        with (
            mock.patch.object(
                pickup, "COORDINATION_ROOT", self.root / "custom-state"
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {"status": "error", "code": "unknown-run"},
                    {
                        "status": "coordinated",
                        "run": {"run_id": intent["run_id"]},
                    },
                ],
            ) as invoke,
        ):
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        self.assertEqual(2, invoke.call_count)
        self.assertIn("--state-root", invoke.call_args_list[0].args[0])
        self.assertNotIn("--state-root", invoke.call_args_list[1].args[0])
        self.assertEqual("legacy-implicit-fallback", result["root_binding_source"])
        self.assertIsNone(result["coordination_root"])
        self.assertFalse(pickup.STATE_ROOT.exists())

    def test_status_without_journal_does_not_fallback_on_transport_error(self) -> None:
        intent = self.intent()
        failure = {
            "kind": "grabowski_bureau_intake_adapter_failure",
            "code": "bureau-runtime-timeout",
            "status": "unknown",
        }
        with (
            mock.patch.object(
                pickup, "COORDINATION_ROOT", self.root / "custom-state"
            ),
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=failure
            ) as invoke,
        ):
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        self.assertEqual(1, invoke.call_count)
        self.assertEqual(failure, result["coordination"])
        self.assertEqual(
            "current-canonical-with-legacy-fallback", result["root_binding_source"]
        )

    def test_status_does_not_create_private_state(self) -> None:
        intent = self.intent()
        self.assertFalse(pickup.STATE_ROOT.exists())
        with mock.patch.object(
            pickup.bureau,
            "_invoke_bureau",
            return_value={"status": "coordinated"},
        ):
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        self.assertFalse(result["journal_available"])
        self.assertEqual(
            str(pickup.COORDINATION_ROOT), result["coordination_root"]
        )
        self.assertEqual("current-canonical", result["root_binding_source"])
        self.assertFalse(pickup.STATE_ROOT.exists())

    def test_status_is_read_only_and_reports_journal_presence(self) -> None:
        intent = self.intent()
        pickup._run_directory(intent["run_id"])
        with mock.patch.object(
            pickup.bureau,
            "_invoke_bureau",
            return_value={"status": "coordinated"},
        ) as invoke:
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        self.assertTrue(result["journal_available"])
        self.assertIn("claim-coordination-status", invoke.call_args.args[0])
        self.assertIn("execution_binding", result)
        self.assertFalse(result["execution_binding"]["actively_bound"])
    def _repair_fixture(
        self, *, heartbeat_at=None, include_heartbeat=False, external=None
    ):
        self._repair_fixture_counter += 1
        intent = self.intent()
        run_id = (
            "BUR-RUN-20260724T120000Z-"
            f"{self._repair_fixture_counter:010x}"
        )
        intent["run_id"] = run_id
        intent["lease_owner_id"] = f"bureau-run:{run_id}"
        key = intent["required_resource_keys"][0]
        purpose = f"Bureau coordinated pickup {intent['run_id']} group other"
        original = self.lease(key, intent["lease_owner_id"])
        original["purpose"] = purpose
        request = pickup._normalize_request(self.request())
        run_dir, acquisition = self.create_acquisition_journal(intent, original)
        blocking = self.coordinated_status(
            intent,
            blocking=True,
            heartbeat_at=heartbeat_at,
            include_heartbeat=include_heartbeat,
            external=external,
        )
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {
                "code": "lease-expired",
                "details": {
                    "resource_key": key,
                    "expires_at_unix": original["expires_at_unix"],
                },
            },
        }
        return intent, request, acquisition, run_dir, blocking, original, key

    def _heartbeat_receipt_fixture(self):
        intent, request, acquisition, run_dir, _blocking, _original, _key = (
            self._repair_fixture(include_heartbeat=True)
        )
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        receipt = {
            "schema_version": 1,
            "kind": "grabowski_bureau_pickup_lease_reacquire",
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "resource_keys": intent["required_resource_keys"],
        }
        receipt["receipt_sha256"] = pickup._sha256(receipt)
        receipt = pickup._validated_lease_repair_receipt(
            run_dir, "lease-reacquire.json", receipt
        )
        return (
            intent,
            request,
            acquisition,
            run_dir,
            journal_identity,
            external,
            receipt,
        )

    def _matching_activity_readback(
        self, intent, journal_identity, external, activity_id
    ):
        external_snapshot = None
        if not external["external_unbound"]:
            external_snapshot = {
                field: external[field]
                for field in (
                    "external_system",
                    "external_id",
                    "external_state",
                    "external_observed_at",
                )
            }
        state = "verifying" if external["external_state"] == "succeeded" else "assigned"
        readback = self.coordinated_status(
            intent,
            state=state,
            include_heartbeat=True,
            external=external_snapshot,
        )
        readback["bound_activity"] = self.bound_activity_status(
            intent, journal_identity, external, activity_id
        )
        return readback

    def _existing_assignment_retry_fixture(self):
        request = self.request()
        normalized = pickup._normalize_request(request)
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        original = self.lease(key, intent["lease_owner_id"])
        original["purpose"] = (
            f"Bureau coordinated pickup {intent['run_id']} group other"
        )
        run_dir, acquisition = self.create_acquisition_journal(intent, original)
        pickup._write_bound_json(run_dir / "request.json", normalized)
        pickup._write_bound_json(run_dir / "intent.json", intent)
        existing = {
            "status": "existing-assignment",
            "run": {"run_id": intent["run_id"], "state": "assigned"},
            "envelope": {"claim_intent": intent},
        }
        return (
            request,
            normalized,
            intent,
            original,
            run_dir,
            acquisition,
            existing,
        )

    def _write_complete_lease_repair_receipt(
        self,
        intent,
        request,
        acquisition,
        run_dir,
        *,
        filename="lease-reacquire.json",
    ):
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }
        group = pickup._acquisition_groups(intent, request)[0]
        receipt = {
            "schema_version": 1,
            "kind": (
                "grabowski_bureau_pickup_lease_rebind"
                if filename == "lease-rebind.json"
                else "grabowski_bureau_pickup_lease_reacquire"
            ),
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "worker_id": intent["worker_id"],
            "task_sha256": intent["task_sha256"],
            "plan_sha256": intent["plan_sha256"],
            "envelope_sha256": journal_identity["envelope_sha256"],
            "claim_intent_sha256": intent["intent_sha256"],
            "external_binding": external,
            "resource_keys": intent["required_resource_keys"],
        }
        if filename == "lease-rebind.json":
            receipt.update(
                {
                    "group": group["name"],
                    "metadata_sha256": acquisition["leases"][0][
                        "metadata_sha256"
                    ],
                }
            )
        else:
            receipt["groups"] = [
                {
                    "group": group["name"],
                    "resource_keys": group["resource_keys"],
                    "reacquired_resource_keys": group["resource_keys"],
                    "method": "same-owner-rebind",
                }
            ]
        lease_generation = [
            pickup._lease_snapshot(
                next(
                    lease
                    for lease in acquisition["leases"]
                    if lease["resource_key"] == resource_key
                )
            )
            for resource_key in intent["required_resource_keys"]
        ]
        receipt["lease_generation"] = lease_generation
        receipt["lease_generation_sha256"] = pickup._sha256(lease_generation)
        receipt["receipt_sha256"] = pickup._sha256(receipt)
        persisted = pickup._validated_lease_repair_receipt(
            run_dir, filename, receipt
        )
        return journal_identity, external, persisted

    def test_repair_receipt_latches_missing_heartbeat_across_execute_retry(
        self,
    ) -> None:
        (
            request,
            normalized,
            intent,
            original,
            run_dir,
            acquisition,
            existing,
        ) = self._existing_assignment_retry_fixture()
        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {"code": "lease-expired"},
        }
        current = self.bound_coordinated_status(intent)
        reacquired = {
            **original,
            "acquired_at_unix": original["expires_at_unix"] + 1,
            "updated_at_unix": original["expires_at_unix"] + 1,
            "expires_at_unix": original["expires_at_unix"] + 301,
        }
        hard_rejection = {
            "kind": "bureau_heartbeat_failure",
            "status": "failed",
            "code": "bound-activity-conflict",
        }
        unscoped_status_reads = 0

        def bureau_call(arguments, **kwargs):
            nonlocal unscoped_status_reads
            if "claim-intent" in arguments:
                return existing
            if "heartbeat" in arguments:
                self.assertTrue(kwargs["mutation"])
                return hard_rejection
            self.assertIn("claim-coordination-status", arguments)
            self.assertNotIn("mutation", kwargs)
            if "--activity-id" not in arguments:
                unscoped_status_reads += 1
                return blocking if unscoped_status_reads == 1 else current
            activity_id = arguments[arguments.index("--activity-id") + 1]
            journal_identity = pickup._journal_run_identity(run_dir, intent)
            external = {
                "external_unbound": True,
                "external_system": None,
                "external_id": None,
                "external_state": None,
                "external_observed_at": None,
            }
            missing = self.bound_coordinated_status(intent)
            missing["bound_activity"] = self.bound_activity_status(
                intent,
                journal_identity,
                external,
                activity_id,
                status="missing",
            )
            return missing

        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[None, reacquired, reacquired],
            ),
            mock.patch.object(
                pickup,
                "_persisted_resource_lease",
                return_value=self.expired_persisted_lease(original),
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "resource_keys": intent["required_resource_keys"],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [reacquired],
                },
            ) as rebind,
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", side_effect=bureau_call
            ) as invoke,
        ):
            with self.assertRaises(pickup.BureauPickupError) as first:
                pickup.grabowski_bureau_pickup_execute(request)
            first_call_count = invoke.call_count
            with self.assertRaises(pickup.BureauPickupError) as second:
                pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual(
            "existing-assignment-lease-repair-heartbeat-rejected",
            first.exception.code,
        )
        self.assertEqual(
            "existing-assignment-lease-repair-heartbeat-readback-missing",
            second.exception.code,
        )
        self.assertTrue(second.exception.details["lease_mutation_committed"])
        self.assertTrue(second.exception.details["rebind_required"])
        rebind.assert_called_once()
        self.assertTrue((run_dir / "lease-reacquire.json").is_file())
        second_calls = invoke.call_args_list[first_call_count:]
        second_status_calls = [
            call
            for call in second_calls
            if "claim-coordination-status" in call.args[0]
        ]
        self.assertEqual(1, len(second_status_calls))
        self.assertIn("--activity-id", second_status_calls[0].args[0])
        first_heartbeat = next(
            call
            for call in invoke.call_args_list[:first_call_count]
            if "heartbeat" in call.args[0]
        )
        first_heartbeat_argv = first_heartbeat.args[0]
        second_status_argv = second_status_calls[0].args[0]
        self.assertEqual(
            first_heartbeat_argv[first_heartbeat_argv.index("--activity-id") + 1],
            second_status_argv[second_status_argv.index("--activity-id") + 1],
        )
        self.assertFalse(
            any("heartbeat" in call.args[0] for call in second_calls)
        )
        self.assertEqual(1, unscoped_status_reads)
        self.assertEqual(normalized["task_id"], acquisition["task_id"])

    def test_expired_recorded_repair_generation_requires_distinct_heartbeat(
        self,
    ) -> None:
        (
            request,
            normalized,
            intent,
            original,
            run_dir,
            acquisition,
            existing,
        ) = self._existing_assignment_retry_fixture()
        journal_identity, external, old_receipt = (
            self._write_complete_lease_repair_receipt(
                intent, normalized, acquisition, run_dir
            )
        )
        expired_generation = [
            {
                **old_receipt["lease_generation"][0],
                "expires_at_unix": int(time.time()) - 1,
            }
        ]
        old_receipt = {
            **old_receipt,
            "lease_generation": expired_generation,
            "lease_generation_sha256": pickup._sha256(expired_generation),
        }
        old_receipt.pop("receipt_sha256")
        old_receipt["receipt_sha256"] = pickup._sha256(old_receipt)
        (run_dir / "lease-reacquire.json").write_bytes(
            pickup._canonical_json(old_receipt)
        )
        pickup._persist_lease_repair_receipt(
            run_dir, "lease-reacquire.json", old_receipt
        )
        old_activity_id = pickup._lease_repair_activity_id(
            old_receipt["receipt_sha256"]
        )

        blocking = self.bound_coordinated_status(intent, blocking=True)
        blocking["lease"] = {
            "status": "active-binding-drift",
            "error": {"code": "lease-expired"},
        }
        now = int(time.time())
        repaired_lease = {
            **original,
            "acquired_at_unix": now,
            "updated_at_unix": now,
            "expires_at_unix": now + 300,
        }
        persisted_expired = {
            **expired_generation[0],
            "purpose": original["purpose"],
        }
        heartbeat_activity_ids = []
        status_activity_ids = []

        def bureau_call(arguments, **kwargs):
            if "claim-intent" in arguments:
                return existing
            if "heartbeat" in arguments:
                self.assertTrue(kwargs["mutation"])
                activity_id = arguments[arguments.index("--activity-id") + 1]
                heartbeat_activity_ids.append(activity_id)
                return {"status": "heartbeat-recorded"}
            self.assertIn("claim-coordination-status", arguments)
            if "--activity-id" not in arguments:
                return blocking
            activity_id = arguments[arguments.index("--activity-id") + 1]
            status_activity_ids.append(activity_id)
            return self._matching_activity_readback(
                intent, journal_identity, external, activity_id
            )

        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[None, None, repaired_lease],
            ),
            mock.patch.object(
                pickup,
                "_persisted_resource_lease",
                return_value=persisted_expired,
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "resource_keys": intent["required_resource_keys"],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [repaired_lease],
                },
            ) as rebind,
            mock.patch.object(
                pickup,
                "_heartbeat_lease_repair",
                wraps=REAL_HEARTBEAT_LEASE_REPAIR,
            ),
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", side_effect=bureau_call
            ),
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual("existing-assignment", result["status"])
        rebind.assert_called_once()
        self.assertEqual(1, len(heartbeat_activity_ids))
        self.assertEqual(heartbeat_activity_ids, status_activity_ids)
        self.assertNotEqual(old_activity_id, heartbeat_activity_ids[0])
        self.assertEqual(
            2, len(list(run_dir.glob("lease-repair-obligation-*.json")))
        )

    def test_tampered_lease_repair_generation_fails_closed(self) -> None:
        (
            request,
            normalized,
            intent,
            _original,
            run_dir,
            acquisition,
            existing,
        ) = self._existing_assignment_retry_fixture()
        _journal_identity, _external, receipt = (
            self._write_complete_lease_repair_receipt(
                intent, normalized, acquisition, run_dir
            )
        )
        tampered_generation = [
            {
                **receipt["lease_generation"][0],
                "updated_at_unix": receipt["lease_generation"][0][
                    "updated_at_unix"
                ]
                + 1,
            }
        ]
        tampered = {**receipt, "lease_generation": tampered_generation}
        tampered.pop("receipt_sha256")
        tampered["receipt_sha256"] = pickup._sha256(tampered)
        (run_dir / "lease-reacquire.json").write_bytes(
            pickup._canonical_json(tampered)
        )

        with mock.patch.object(
            pickup.bureau, "_invoke_bureau", return_value=existing
        ) as invoke:
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual(
            "existing-assignment-lease-repair-receipt-generation-invalid",
            raised.exception.code,
        )
        self.assertEqual(1, invoke.call_count)

    def test_recorded_repair_activity_allows_execute_retry_read_only(self) -> None:
        (
            request,
            normalized,
            intent,
            _original,
            run_dir,
            acquisition,
            existing,
        ) = self._existing_assignment_retry_fixture()
        journal_identity, external, receipt = (
            self._write_complete_lease_repair_receipt(
                intent, normalized, acquisition, run_dir
            )
        )
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        recorded = self._matching_activity_readback(
            intent, journal_identity, external, activity_id
        )
        live_generation = receipt["lease_generation"]
        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                return_value=live_generation[0],
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[existing, recorded],
            ) as invoke,
            mock.patch.object(
                pickup.resources, "rebind_same_owner_resources"
            ) as rebind,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(2, invoke.call_count)
        status_argv = invoke.call_args_list[1].args[0]
        self.assertIn("claim-coordination-status", status_argv)
        self.assertEqual(
            activity_id, status_argv[status_argv.index("--activity-id") + 1]
        )
        self.assertFalse(
            any("heartbeat" in call.args[0] for call in invoke.call_args_list)
        )
        rebind.assert_not_called()

    def test_two_final_repair_receipts_block_execute_retry_before_status(self) -> None:
        (
            request,
            normalized,
            intent,
            _original,
            run_dir,
            acquisition,
            existing,
        ) = self._existing_assignment_retry_fixture()
        _journal_identity, _external, first_receipt = (
            self._write_complete_lease_repair_receipt(
                intent, normalized, acquisition, run_dir
            )
        )
        self._write_complete_lease_repair_receipt(
            intent,
            normalized,
            acquisition,
            run_dir,
            filename="lease-rebind.json",
        )
        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                return_value=first_receipt["lease_generation"][0],
            ),
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=existing
            ) as invoke,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual(
            "existing-assignment-lease-repair-receipt-ambiguous",
            raised.exception.code,
        )
        self.assertEqual(1, invoke.call_count)
        self.assertFalse(
            any(
                "claim-coordination-status" in call.args[0]
                or "heartbeat" in call.args[0]
                for call in invoke.call_args_list
            )
        )

    def test_self_consistent_tampered_repair_receipt_blocks_execute_retry(
        self,
    ) -> None:
        (
            request,
            normalized,
            intent,
            _original,
            run_dir,
            acquisition,
            existing,
        ) = self._existing_assignment_retry_fixture()
        _journal_identity, _external, receipt = (
            self._write_complete_lease_repair_receipt(
                intent, normalized, acquisition, run_dir
            )
        )
        tampered = {**receipt, "worker_id": "other-worker"}
        tampered.pop("receipt_sha256")
        tampered["receipt_sha256"] = pickup._sha256(tampered)
        (run_dir / "lease-reacquire.json").write_bytes(
            pickup._canonical_json(tampered)
        )
        with mock.patch.object(
            pickup.bureau, "_invoke_bureau", return_value=existing
        ) as invoke:
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual(
            "existing-assignment-lease-repair-receipt-binding-mismatch",
            raised.exception.code,
        )
        self.assertEqual(1, invoke.call_count)

    def test_recorded_repair_activity_with_stale_run_allows_execute_retry(
        self,
    ) -> None:
        (
            request,
            normalized,
            intent,
            _original,
            run_dir,
            acquisition,
            existing,
        ) = self._existing_assignment_retry_fixture()
        journal_identity, external, receipt = (
            self._write_complete_lease_repair_receipt(
                intent, normalized, acquisition, run_dir
            )
        )
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        recorded = self._matching_activity_readback(
            intent, journal_identity, external, activity_id
        )
        stale_at = self.utc_heartbeat(
            pickup.EXECUTION_HEARTBEAT_MAX_AGE_SECONDS + 120
        )
        recorded["run"]["heartbeat_at"] = stale_at
        recorded["bound_activity"]["bound_activity"]["heartbeat_at"] = stale_at
        live_generation = receipt["lease_generation"]
        with (
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                return_value=live_generation[0],
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[existing, recorded],
            ) as invoke,
        ):
            result = pickup.grabowski_bureau_pickup_execute(request)

        self.assertEqual("existing-assignment", result["status"])
        self.assertEqual(2, invoke.call_count)
        status_argv = invoke.call_args_list[1].args[0]
        self.assertIn("--activity-id", status_argv)
        self.assertFalse(
            any("heartbeat" in call.args[0] for call in invoke.call_args_list)
        )

    def test_expired_recovery_rejects_foreign_or_drifted_persisted_lineage(self,
    ) -> None:
        cases = (
            (
                {"owner_id": "bureau-run:foreign-owner"},
                "existing-assignment-lease-foreign-owner",
            ),
            (
                {"purpose": "different-purpose"},
                "existing-assignment-lease-history-binding-mismatch",
            ),
            (
                {"metadata_sha256": "f" * 64},
                "existing-assignment-lease-history-binding-mismatch",
            ),
        )
        for overrides, expected_cause in cases:
            with self.subTest(expected_cause=expected_cause, overrides=overrides):
                intent, request, acquisition, run_dir, blocking, original, _key = (
                    self._repair_fixture(include_heartbeat=True)
                )
                persisted = self.expired_persisted_lease(original, **overrides)
                with (
                    mock.patch.object(
                        pickup.resources, "inspect_resource", return_value=None
                    ),
                    mock.patch.object(
                        pickup, "_persisted_resource_lease", return_value=persisted
                    ),
                    mock.patch.object(
                        pickup.resources, "rebind_same_owner_resources"
                    ) as rebind,
                    mock.patch.object(pickup.resources, "acquire_resources") as acquire,
                ):
                    with self.assertRaises(pickup.BureauPickupError) as raised:
                        pickup._repair_existing_assignment_lease_binding(
                            blocking, intent, request, acquisition, run_dir,
                            self.default_registry_binding,
                        )
                self.assertEqual(
                    "existing-assignment-lease-reacquire-failed", raised.exception.code
                )
                self.assertEqual(expected_cause, raised.exception.details["cause_code"])
                rebind.assert_not_called()
                acquire.assert_not_called()

    def test_expired_recovery_rejects_missing_or_live_historical_readback(self) -> None:
        intent, request, acquisition, run_dir, blocking, original, _key = (
            self._repair_fixture(include_heartbeat=True)
        )
        live_history = self.expired_persisted_lease(
            original, expires_at_unix=int(time.time()) + 60
        )
        for persisted, expected_cause in (
            (None, "existing-assignment-expired-lease-history-missing"),
            (live_history, "existing-assignment-lease-current-readback-drift"),
        ):
            with self.subTest(expected_cause=expected_cause):
                with (
                    mock.patch.object(
                        pickup.resources, "inspect_resource", return_value=None
                    ),
                    mock.patch.object(
                        pickup, "_persisted_resource_lease", return_value=persisted
                    ),
                    mock.patch.object(
                        pickup.resources, "rebind_same_owner_resources"
                    ) as rebind,
                    mock.patch.object(pickup.resources, "acquire_resources") as acquire,
                ):
                    with self.assertRaises(pickup.BureauPickupError) as raised:
                        pickup._repair_existing_assignment_lease_binding(
                            blocking, intent, request, acquisition, run_dir,
                            self.default_registry_binding,
                        )
                self.assertEqual(expected_cause, raised.exception.details["cause_code"])
                rebind.assert_not_called()
                acquire.assert_not_called()

    def test_stale_heartbeat_exact_expired_lease_repair_heartbeats_once(self) -> None:
        intent, request, acquisition, run_dir, blocking, original, _key = (
            self._repair_fixture(
                heartbeat_at=self.utc_heartbeat(
                    pickup.EXECUTION_HEARTBEAT_MAX_AGE_SECONDS + 120
                ),
                include_heartbeat=True,
            )
        )
        reacquired = {
            **original,
            "acquired_at_unix": original["expires_at_unix"] + 1,
            "updated_at_unix": original["expires_at_unix"] + 1,
            "expires_at_unix": original["expires_at_unix"] + 301,
        }
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        external = {
            "external_unbound": True,
            "external_system": None,
            "external_id": None,
            "external_state": None,
            "external_observed_at": None,
        }

        def bureau_call(arguments, **kwargs):
            if "heartbeat" in arguments:
                self.assertTrue(kwargs["mutation"])
                return {"status": "heartbeat-recorded"}
            self.assertIn("claim-coordination-status", arguments)
            activity_id = arguments[arguments.index("--activity-id") + 1]
            readback = self.coordinated_status(intent, include_heartbeat=True)
            readback["bound_activity"] = self.bound_activity_status(
                intent, journal_identity, external, activity_id
            )
            return readback

        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None, reacquired]
            ),
            mock.patch.object(pickup,
                "_persisted_resource_lease",
                return_value=self.expired_persisted_lease(original),
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "resource_keys": intent["required_resource_keys"],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [reacquired],
                },
            ) as rebind,
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", side_effect=bureau_call
            ) as invoke,
        ):
            repaired = pickup._repair_existing_assignment_lease_binding(
                blocking,
                intent,
                request,
                acquisition,
                run_dir,
                self.default_registry_binding,
            )
        self.assertFalse(
            pickup._classify_execution_binding(blocking["run"])["actively_bound"]
        )
        self.assertFalse(repaired["blocking"])
        rebind.assert_called_once()
        heartbeat_calls = [
            call for call in invoke.call_args_list if "heartbeat" in call.args[0]
        ]
        self.assertEqual(1, len(heartbeat_calls))
        argv = heartbeat_calls[0].args[0]
        self.assertIn("--bound-activity", argv)
        self.assertIn("--external-unbound", argv)
        self.assertTrue((run_dir / "lease-reacquire.json").is_file())

    def test_valid_noop_lease_repair_does_not_heartbeat(self) -> None:
        intent, request, acquisition, run_dir, blocking, original, _key = (
            self._repair_fixture(include_heartbeat=True)
        )
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=original
            ),
            mock.patch.object(
                pickup.resources, "rebind_same_owner_resources"
            ) as rebind,
            mock.patch.object(pickup, "_heartbeat_lease_repair") as heartbeat,
        ):
            repaired = pickup._repair_existing_assignment_lease_binding(
                blocking,
                intent,
                request,
                acquisition,
                run_dir,
                self.default_registry_binding,
            )
        self.assertFalse(repaired)
        rebind.assert_not_called()
        heartbeat.assert_not_called()
        self.assertFalse((run_dir / "lease-reacquire.json").exists())

    def test_repair_identity_drift_blocks_before_resource_mutation(self) -> None:
        identity_cases = (
            ("state", "failed"),
            ("state", "unknown-state"),
            ("run_id", "BUR-RUN-20260724T120000Z-ffffffffff"),
            ("task_id", "TEST-T999"),
            ("worker_id", "other-worker"),
            ("task_sha256", "a" * 64),
            ("plan_sha256", "b" * 64),
            ("envelope_sha256", "c" * 64),
        )
        for field, value in identity_cases:
            with self.subTest(field=field):
                intent, request, acquisition, run_dir, blocking, _original, _key = (
                    self._repair_fixture(include_heartbeat=True)
                )
                blocking["run"][field] = value
                with (
                    mock.patch.object(
                        pickup.resources, "rebind_same_owner_resources"
                    ) as rebind,
                    mock.patch.object(pickup.resources, "acquire_resources") as acquire,
                ):
                    with self.assertRaises(pickup.BureauPickupError):
                        pickup._repair_existing_assignment_lease_binding(
                            blocking,
                            intent,
                            request,
                            acquisition,
                            run_dir,
                            self.default_registry_binding,
                        )
                rebind.assert_not_called()
                acquire.assert_not_called()

    def test_current_task_and_plan_drift_block_before_resource_mutation(self) -> None:
        for code in ("orphan-recovery-task-drift", "orphan-recovery-plan-drift"):
            with self.subTest(code=code):
                intent, request, acquisition, run_dir, blocking, _original, _key = (
                    self._repair_fixture(include_heartbeat=True)
                )
                with (
                    mock.patch.object(
                        pickup,
                        "_current_registry_revision_proof",
                        side_effect=pickup.BureauPickupError(code),
                    ),
                    mock.patch.object(
                        pickup.resources, "rebind_same_owner_resources"
                    ) as rebind,
                    mock.patch.object(pickup.resources, "acquire_resources") as acquire,
                ):
                    with self.assertRaises(pickup.BureauPickupError) as raised:
                        pickup._repair_existing_assignment_lease_binding(
                            blocking,
                            intent,
                            request,
                            acquisition,
                            run_dir,
                            self.default_registry_binding,
                        )
                self.assertEqual(code, raised.exception.code)
                rebind.assert_not_called()
                acquire.assert_not_called()

    def test_claim_release_and_acquisition_drift_block_before_resource_mutation(
        self,
    ) -> None:
        def wrong_claim(_intent, _coordination, _acquisition):
            _coordination["claim_intent_sha256"] = "f" * 64

        def wrong_release_owner(_intent, _coordination, _acquisition):
            _coordination["release"]["owner_id"] = "bureau-run:foreign"

        def wrong_release_resources(_intent, _coordination, _acquisition):
            _coordination["release"]["resource_keys"] = ["path:/tmp/foreign"]

        def wrong_acquisition_task(_intent, _coordination, _acquisition):
            _acquisition["task_id"] = "TEST-T999"
            _acquisition["acquisition_sha256"] = pickup._sha256(
                {
                    key: value
                    for key, value in _acquisition.items()
                    if key != "acquisition_sha256"
                }
            )

        def wrong_acquisition_lease_owner(_intent, _coordination, _acquisition):
            _acquisition["leases"][0]["owner_id"] = "bureau-run:foreign"
            _acquisition["acquisition_sha256"] = pickup._sha256(
                {
                    key: value
                    for key, value in _acquisition.items()
                    if key != "acquisition_sha256"
                }
            )

        cases = (
            wrong_claim,
            wrong_release_owner,
            wrong_release_resources,
            wrong_acquisition_task,
            wrong_acquisition_lease_owner,
        )
        for mutate_binding in cases:
            with self.subTest(case=mutate_binding.__name__):
                intent, request, acquisition, run_dir, blocking, _original, _key = (
                    self._repair_fixture(include_heartbeat=True)
                )
                mutate_binding(intent, blocking, acquisition)
                with (
                    mock.patch.object(
                        pickup.resources, "rebind_same_owner_resources"
                    ) as rebind,
                    mock.patch.object(pickup.resources, "acquire_resources") as acquire,
                ):
                    with self.assertRaises(pickup.BureauPickupError):
                        pickup._repair_existing_assignment_lease_binding(
                            blocking,
                            intent,
                            request,
                            acquisition,
                            run_dir,
                            self.default_registry_binding,
                        )
                rebind.assert_not_called()
                acquire.assert_not_called()

    def test_external_snapshot_drift_blocks_before_resource_mutation(self) -> None:
        external_cases = (
            {
                "external_system": "tmux",
                "external_id": "session-1",
                "external_state": "running",
                "external_observed_at": None,
            },
            {
                "external_system": "tmux",
                "external_id": "session-1",
                "external_state": "running",
                "external_observed_at": "not-a-timestamp",
            },
            {
                "external_system": "tmux",
                "external_id": "session-1",
                "external_state": "running",
                "external_observed_at": self.utc_heartbeat(
                    pickup.EXECUTION_HEARTBEAT_MAX_AGE_SECONDS + 60
                ),
            },
        )
        for external in external_cases:
            with self.subTest(external=external):
                intent, request, acquisition, run_dir, blocking, _original, _key = (
                    self._repair_fixture(include_heartbeat=True, external=external)
                )
                with (
                    mock.patch.object(
                        pickup.resources, "rebind_same_owner_resources"
                    ) as rebind,
                    mock.patch.object(pickup.resources, "acquire_resources") as acquire,
                ):
                    with self.assertRaises(pickup.BureauPickupError):
                        pickup._repair_existing_assignment_lease_binding(
                            blocking,
                            intent,
                            request,
                            acquisition,
                            run_dir,
                            self.default_registry_binding,
                        )
                rebind.assert_not_called()
                acquire.assert_not_called()

    def test_ambiguous_heartbeat_reads_exact_activity_and_recovers_recorded(
        self,
    ) -> None:
        (
            intent,
            request,
            acquisition,
            _run_dir,
            journal_identity,
            external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        ambiguous = {
            "schema_version": 1,
            "kind": "grabowski_bureau_intake_adapter_failure",
            "code": "bureau-runtime-timeout",
            "effect_started": True,
            "ambiguity": True,
        }

        def bureau_call(arguments, **kwargs):
            if "heartbeat" in arguments:
                self.assertTrue(kwargs["mutation"])
                return ambiguous
            self.assertIn("claim-coordination-status", arguments)
            self.assertNotIn("mutation", kwargs)
            activity_id = arguments[arguments.index("--activity-id") + 1]
            return self._matching_activity_readback(
                intent, journal_identity, external, activity_id
            )

        with (
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", side_effect=bureau_call
            ) as invoke,
        ):
            readback = pickup._heartbeat_lease_repair(
                intent,
                request,
                acquisition,
                self.default_registry_binding,
                journal_identity,
                external,
                receipt,
            )
        self.assertFalse(readback["blocking"])
        self.assertEqual(2, invoke.call_count)
        self.assertEqual(
            1,
            sum("heartbeat" in call.args[0] for call in invoke.call_args_list),
        )
        status_argv = invoke.call_args_list[1].args[0]
        self.assertIn("--activity-id", status_argv)

    def test_heartbeat_lease_repair_stale_run_readback_blocks_resume(self) -> None:
        (
            intent,
            request,
            acquisition,
            _run_dir,
            journal_identity,
            external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        stale_readback = self._matching_activity_readback(
            intent, journal_identity, external, activity_id
        )
        stale_readback["run"]["heartbeat_at"] = self.utc_heartbeat(
            pickup.EXECUTION_HEARTBEAT_MAX_AGE_SECONDS + 120
        )

        with mock.patch.object(
            pickup.bureau,
            "_invoke_bureau",
            side_effect=[{"status": "heartbeat-recorded"}, stale_readback],
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                REAL_HEARTBEAT_LEASE_REPAIR(
                    intent,
                    request,
                    acquisition,
                    self.default_registry_binding,
                    journal_identity,
                    external,
                    receipt,
                )

        self.assertEqual(
            "existing-assignment-execution-not-bound", raised.exception.code
        )
        self.assertIn("heartbeat_stale", raised.exception.details["reason_codes"])

    def test_nested_bureau_activity_status_contract_proves_heartbeat(self) -> None:
        (
            intent,
            request,
            acquisition,
            _run_dir,
            journal_identity,
            external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        nested_readback = self._matching_activity_readback(
            intent, journal_identity, external, activity_id
        )
        with (
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[{"status": "heartbeat-recorded"}, nested_readback],
            ) as invoke,
        ):
            readback = pickup._heartbeat_lease_repair(
                intent,
                request,
                acquisition,
                self.default_registry_binding,
                journal_identity,
                external,
                receipt,
            )
        self.assertIs(readback, nested_readback)
        self.assertEqual(
            "bureau_bound_activity_status", readback["bound_activity"]["kind"]
        )
        self.assertEqual(
            "bureau.bound_activity_heartbeat",
            readback["bound_activity"]["bound_activity"]["kind"],
        )
        self.assertEqual(2, invoke.call_count)

    def test_flat_or_conflicting_activity_readback_blocks_without_retry(self) -> None:
        (
            intent,
            request,
            acquisition,
            _run_dir,
            journal_identity,
            external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        cases = (
            "flat-shortcut",
            "wrapper-extra-field",
            "wrapper-run-drift",
            "recorded-null-payload",
            "event-source-drift",
            "event-evidence-missing",
            "event-evidence-source-drift",
            "event-heartbeat-malformed",
            "activity-worker-drift",
        )
        for case in cases:
            with self.subTest(case=case):
                conflicting = self._matching_activity_readback(
                    intent, journal_identity, external, activity_id
                )
                status = conflicting["bound_activity"]
                if case == "flat-shortcut":
                    conflicting["bound_activity"] = status["bound_activity"][
                        "activity"
                    ]
                elif case == "wrapper-extra-field":
                    status["unexpected"] = True
                elif case == "wrapper-run-drift":
                    status["run_id"] = "BUR-RUN-20260724T120000Z-ffffffffff"
                elif case == "recorded-null-payload":
                    status["bound_activity"] = None
                elif case == "event-source-drift":
                    status["bound_activity"]["source"] = "heartbeat"
                elif case == "event-evidence-missing":
                    del status["bound_activity"]["evidence"]
                elif case == "event-evidence-source-drift":
                    status["bound_activity"]["evidence"]["source"] = "adapter.observe"
                elif case == "event-heartbeat-malformed":
                    status["bound_activity"]["heartbeat_at"] = "not-a-timestamp"
                else:
                    status["bound_activity"]["activity"]["worker_id"] = "other"
                with (
                    mock.patch.object(
                        pickup,
                        "_heartbeat_lease_repair",
                        wraps=REAL_HEARTBEAT_LEASE_REPAIR,
                    ),
                    mock.patch.object(
                        pickup.bureau,
                        "_invoke_bureau",
                        side_effect=[
                            {"status": "heartbeat-recorded"},
                            conflicting,
                        ],
                    ) as invoke,
                ):
                    with self.assertRaises(pickup.BureauPickupError) as raised:
                        pickup._heartbeat_lease_repair(
                            intent,
                            request,
                            acquisition,
                            self.default_registry_binding,
                            journal_identity,
                            external,
                            receipt,
                        )
                self.assertEqual(
                    "existing-assignment-lease-repair-heartbeat-readback-conflict",
                    raised.exception.code,
                )
                self.assertEqual(2, invoke.call_count)
                self.assertEqual(
                    1,
                    sum(
                        "heartbeat" in call.args[0]
                        for call in invoke.call_args_list
                    ),
                )

    def test_bound_activity_readback_requires_fresh_canonical_adapter_evidence(self) -> None:
        (
            intent,
            request,
            acquisition,
            run_dir,
            _blocking,
            _original,
            _key,
        ) = self._repair_fixture(
            include_heartbeat=True,
            external={
                "external_system": "test-system",
                "external_id": "job-123",
                "external_state": "running",
                "external_observed_at": "2026-07-24T12:00:00Z",
            },
        )
        del request
        journal_identity = pickup._journal_run_identity(run_dir, intent)
        external = {
            "external_unbound": False,
            "external_system": "test-system",
            "external_id": "job-123",
            "external_state": "running",
            "external_observed_at": "2026-07-24T12:00:00Z",
        }
        receipt = {
            "schema_version": 1,
            "kind": "grabowski_bureau_pickup_lease_reacquire",
            "run_id": intent["run_id"],
            "task_id": intent["task_id"],
            "resource_keys": intent["required_resource_keys"],
        }
        receipt["receipt_sha256"] = pickup._sha256(receipt)
        receipt = pickup._validated_lease_repair_receipt(
            run_dir, "lease-reacquire.json", receipt
        )
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        canonical = self._matching_activity_readback(
            intent, journal_identity, external, activity_id
        )
        accepted = pickup._validate_lease_repair_activity_status(
            canonical,
            intent,
            acquisition,
            journal_identity,
            external,
            activity_id,
            action="repair",
        )
        self.assertIs(accepted, canonical)

        for field, value in (
            ("observed_state", "queued"),
            ("observed_at", external["external_observed_at"]),
            ("external_id", "other-job"),
        ):
            with self.subTest(field=field):
                conflicting = self._matching_activity_readback(
                    intent, journal_identity, external, activity_id
                )
                conflicting["bound_activity"]["bound_activity"]["evidence"][field] = value
                with self.assertRaises(pickup.BureauPickupError) as raised:
                    pickup._validate_lease_repair_activity_status(
                        conflicting,
                        intent,
                        acquisition,
                        journal_identity,
                        external,
                        activity_id,
                        action="repair",
                    )
                self.assertEqual(
                    "existing-assignment-lease-repair-heartbeat-readback-conflict",
                    raised.exception.code,
                )

    def test_ambiguous_heartbeat_missing_readback_blocks_without_retry(self) -> None:
        (
            intent,
            request,
            acquisition,
            _run_dir,
            journal_identity,
            external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        missing = self.coordinated_status(intent, include_heartbeat=True)
        activity_id = pickup._lease_repair_activity_id(receipt["receipt_sha256"])
        missing["bound_activity"] = self.bound_activity_status(
            intent,
            journal_identity,
            external,
            activity_id,
            status="missing",
        )
        with (
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[
                    {
                        "kind": "grabowski_bureau_intake_adapter_failure",
                        "code": "bureau-output-invalid",
                        "effect_started": True,
                        "ambiguity": True,
                    },
                    missing,
                ],
            ) as invoke,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup._heartbeat_lease_repair(
                    intent, request, acquisition,
                    self.default_registry_binding,
                    journal_identity,
                    external,
                    receipt,
                )
        self.assertEqual(
            "existing-assignment-lease-repair-heartbeat-readback-missing", raised.exception.code,
        )
        self.assertTrue(raised.exception.details["rebind_required"])
        self.assertTrue(raised.exception.details["definitively_missing"])
        self.assertEqual(2, invoke.call_count)
        self.assertEqual(
            1,
            sum("heartbeat" in call.args[0] for call in invoke.call_args_list),
        )

    def test_deterministic_duplicate_heartbeat_activity_is_idempotent(self) -> None:
        (
            intent,
            request,
            acquisition,
            _run_dir,
            journal_identity,
            external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        mutation_activity_ids = []

        def bureau_call(arguments, **kwargs):
            activity_id = arguments[arguments.index("--activity-id") + 1]
            if "heartbeat" in arguments:
                self.assertTrue(kwargs["mutation"])
                mutation_activity_ids.append(activity_id)
                return {
                    "status": (
                        "heartbeat-recorded"
                        if len(mutation_activity_ids) == 1
                        else "heartbeat-already-recorded"
                    )
                }
            return self._matching_activity_readback(
                intent, journal_identity, external, activity_id
            )

        with (
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(pickup.bureau, "_invoke_bureau", side_effect=bureau_call),
        ):
            for _ in range(2):
                pickup._heartbeat_lease_repair(
                    intent,
                    request,
                    acquisition,
                    self.default_registry_binding,
                    journal_identity,
                    external,
                    receipt,
                )
        self.assertEqual(2, len(mutation_activity_ids))
        self.assertEqual(mutation_activity_ids[0], mutation_activity_ids[1])
        self.assertEqual(
            f"lease-repair:{receipt['receipt_sha256']}", mutation_activity_ids[0]
        )

    def test_bound_heartbeat_carries_exact_external_snapshot(self) -> None:
        (
            intent,
            request,
            acquisition,
            _run_dir,
            journal_identity,
            _external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        external = {
            "external_unbound": False,
            "external_system": "tmux",
            "external_id": "session-1",
            "external_state": "running",
            "external_observed_at": self.utc_heartbeat(),
        }

        def bureau_call(arguments, **kwargs):
            activity_id = arguments[arguments.index("--activity-id") + 1]
            if "heartbeat" in arguments:
                self.assertTrue(kwargs["mutation"])
                self.assertNotIn("--external-unbound", arguments)
                for field in (
                    "external_system",
                    "external_id",
                    "external_state",
                    "external_observed_at",
                ):
                    flag = f"--{field.replace('_', '-')}"
                    self.assertEqual(
                        external[field], arguments[arguments.index(flag) + 1]
                    )
                return {"status": "heartbeat-recorded"}
            return self._matching_activity_readback(
                intent, journal_identity, external, activity_id
            )

        with (
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(pickup.bureau, "_invoke_bureau", side_effect=bureau_call),
        ):
            readback = pickup._heartbeat_lease_repair(
                intent,
                request,
                acquisition,
                self.default_registry_binding,
                journal_identity,
                external,
                receipt,
            )
        self.assertEqual(
            external["external_observed_at"],
            readback["run"]["external_observed_at"],
        )

    def test_hard_heartbeat_rejection_after_lease_receipt_blocks(self) -> None:
        (
            intent,
            request,
            acquisition,
            run_dir,
            journal_identity,
            external,
            receipt,
        ) = self._heartbeat_receipt_fixture()
        with (
            mock.patch.object(
                pickup, "_heartbeat_lease_repair", wraps=REAL_HEARTBEAT_LEASE_REPAIR
            ),
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                return_value={
                    "kind": "bureau_heartbeat_failure",
                    "status": "failed",
                    "code": "bound-activity-conflict",
                },
            ) as invoke,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup._heartbeat_lease_repair(
                    intent,
                    request,
                    acquisition,
                    self.default_registry_binding,
                    journal_identity,
                    external,
                    receipt,
                )
        self.assertEqual(
            "existing-assignment-lease-repair-heartbeat-rejected", raised.exception.code,
        )
        self.assertTrue(raised.exception.details["lease_mutation_committed"])
        self.assertTrue((run_dir / "lease-reacquire.json").is_file())
        self.assertEqual(1, invoke.call_count)

    def test_fresh_internal_heartbeat_allows_reacquire(self) -> None:
        intent, request, acquisition, run_dir, blocking, original, key = (
            self._repair_fixture(include_heartbeat=True)
        )
        reacquired = {
            **original,
            "acquired_at_unix": original["expires_at_unix"] + 1,
            "updated_at_unix": original["expires_at_unix"] + 1,
            "expires_at_unix": original["expires_at_unix"] + 301,
        }
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None, reacquired]
            ),
            mock.patch.object(
                pickup,
                "_persisted_resource_lease",
                return_value=self.expired_persisted_lease(original),
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "resource_keys": [original["resource_key"]],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [reacquired],
                },
            ) as rebind,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            repaired = pickup._repair_existing_assignment_lease_binding(
                blocking, intent, request, acquisition, run_dir,
                self.default_registry_binding,
            )
        self.assertTrue(repaired)
        rebind.assert_called_once()
        acquire.assert_not_called()
        self.assertTrue((run_dir / "lease-reacquire.json").is_file())

    def test_malformed_and_future_heartbeat_block_reacquire(self) -> None:
        for heartbeat_at, reason in (
            ("not-a-timestamp", "heartbeat_malformed"),
            (
                (datetime.now(timezone.utc) + timedelta(hours=1)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "heartbeat_future",
            ),
        ):
            intent, request, acquisition, run_dir, blocking, _original, _key = (
                self._repair_fixture(heartbeat_at=heartbeat_at, include_heartbeat=True)
            )
            with mock.patch.object(pickup.resources, "acquire_resources") as acquire:
                with self.assertRaises(pickup.BureauPickupError) as raised:
                    pickup._repair_existing_assignment_lease_binding(
                        blocking, intent, request, acquisition, run_dir,
                        self.default_registry_binding,
                    )
            self.assertEqual(
                "existing-assignment-execution-not-bound", raised.exception.code
            )
            self.assertIn(reason, raised.exception.details["reason_codes"])
            self.assertIsNotNone(
                raised.exception.details.get("heartbeat_parse_error")
                or raised.exception.details.get("heartbeat_age_seconds")
            )
            acquire.assert_not_called()

    def test_incomplete_external_binding_blocks_reacquire(self) -> None:
        intent, request, acquisition, run_dir, blocking, _original, _key = (
            self._repair_fixture(
                include_heartbeat=True,
                external={
                    "external_system": "tmux",
                    "external_id": None,
                    "external_state": "running",
                },
            )
        )
        with mock.patch.object(pickup.resources, "acquire_resources") as acquire:
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup._repair_existing_assignment_lease_binding(
                    blocking, intent, request, acquisition, run_dir,
                    self.default_registry_binding,
                )
        self.assertEqual(
            "existing-assignment-execution-not-bound", raised.exception.code
        )
        self.assertIn(
            "external_binding_incomplete", raised.exception.details["reason_codes"]
        )
        self.assertIn("external_id", raised.exception.details["missing_bindings"])
        acquire.assert_not_called()

    def test_complete_fresh_external_binding_allows_reacquire(self) -> None:
        intent, request, acquisition, run_dir, blocking, original, _key = (
            self._repair_fixture(
                include_heartbeat=True,
                external={
                    "external_system": "tmux",
                    "external_id": "session-1",
                    "external_state": "running",
                },
            )
        )
        reacquired = {
            **original,
            "acquired_at_unix": original["expires_at_unix"] + 1,
            "updated_at_unix": original["expires_at_unix"] + 1,
            "expires_at_unix": original["expires_at_unix"] + 301,
        }
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None, reacquired]
            ),
            mock.patch.object(
                pickup,
                "_persisted_resource_lease",
                return_value=self.expired_persisted_lease(original),
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "resource_keys": [original["resource_key"]],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [reacquired],
                },
            ) as rebind,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            repaired = pickup._repair_existing_assignment_lease_binding(
                blocking, intent, request, acquisition, run_dir,
                self.default_registry_binding,
            )
        self.assertTrue(repaired)
        rebind.assert_called_once()
        acquire.assert_not_called()

    def test_verifying_with_succeeded_external_allows_reacquire(self) -> None:
        intent, request, acquisition, run_dir, blocking, original, _key = (
            self._repair_fixture(
                include_heartbeat=True,
                external={
                    "external_system": "tmux",
                    "external_id": "session-1",
                    "external_state": "succeeded",
                },
            )
        )
        blocking["run"]["state"] = "verifying"
        reacquired = {
            **original,
            "acquired_at_unix": original["expires_at_unix"] + 1,
            "updated_at_unix": original["expires_at_unix"] + 1,
            "expires_at_unix": original["expires_at_unix"] + 301,
        }
        with (
            mock.patch.object(
                pickup.resources, "inspect_resource", side_effect=[None, reacquired]
            ),
            mock.patch.object(
                pickup,
                "_persisted_resource_lease",
                return_value=self.expired_persisted_lease(original),
            ),
            mock.patch.object(
                pickup.resources,
                "rebind_same_owner_resources",
                return_value={
                    "owner_id": intent["lease_owner_id"],
                    "resource_keys": [original["resource_key"]],
                    "metadata_sha256": original["metadata_sha256"],
                    "leases": [reacquired],
                },
            ) as rebind,
            mock.patch.object(pickup.resources, "acquire_resources") as acquire,
        ):
            repaired = pickup._repair_existing_assignment_lease_binding(
                blocking, intent, request, acquisition, run_dir,
                self.default_registry_binding,
            )
        self.assertTrue(repaired)
        rebind.assert_called_once()
        acquire.assert_not_called()

    def test_invalid_or_inconsistent_external_state_blocks_reacquire(self) -> None:
        cases = (
            (
                "assigned",
                "crashed",
                "external_state_invalid",
            ),
            (
                "assigned",
                "succeeded",
                "external_state_inconsistent",
            ),
            (
                "verifying",
                "running",
                "external_state_inconsistent",
            ),
            (
                "verifying",
                "queued",
                "external_state_inconsistent",
            ),
        )
        for run_state, external_state, reason in cases:
            intent, request, acquisition, run_dir, blocking, _original, _key = (
                self._repair_fixture(
                    include_heartbeat=True,
                    external={
                        "external_system": "tmux",
                        "external_id": "session-1",
                        "external_state": external_state,
                    },
                )
            )
            blocking["run"]["state"] = run_state
            with mock.patch.object(pickup.resources, "acquire_resources") as acquire:
                with self.assertRaises(pickup.BureauPickupError) as raised:
                    pickup._repair_existing_assignment_lease_binding(
                        blocking, intent, request, acquisition, run_dir,
                        self.default_registry_binding,
                    )
            self.assertEqual(
                "existing-assignment-execution-not-bound", raised.exception.code
            )
            self.assertIn(reason, raised.exception.details["reason_codes"])
            self.assertEqual(
                "attention_required",
                raised.exception.details["execution_binding"]["classification"],
            )
            acquire.assert_not_called()

    def test_unknown_run_state_is_not_terminal_and_attention_required(self) -> None:
        binding = pickup._classify_execution_binding(
            {
                "run_id": "run-unknown",
                "state": "weird-state",
                "worker_id": "worker-1",
                "heartbeat_at": self.utc_heartbeat(10),
            }
        )
        self.assertFalse(pickup._run_is_terminal({"state": "weird-state"}))
        self.assertFalse(pickup._run_is_terminal({"state": "running"}))
        self.assertTrue(pickup._run_is_terminal({"state": "failed"}))
        self.assertTrue(pickup._run_is_terminal({"state": "succeeded"}))
        self.assertTrue(pickup._run_is_terminal({"state": "cancelled"}))
        self.assertTrue(pickup._run_is_terminal({"state": "orphaned"}))
        self.assertEqual("attention_required", binding["classification"])
        self.assertIn("state_unknown", binding["reason_codes"])
        self.assertFalse(binding["actively_bound"])

    def test_status_projects_execution_binding(self) -> None:
        intent = self.intent()
        stale = self.coordinated_status(
            intent,
            heartbeat_at=self.utc_heartbeat(
                pickup.EXECUTION_HEARTBEAT_MAX_AGE_SECONDS + 60
            ),
            include_heartbeat=True,
        )
        with mock.patch.object(pickup.bureau, "_invoke_bureau", return_value=stale):
            result = pickup.grabowski_bureau_pickup_status(intent["run_id"])
        binding = result["execution_binding"]
        self.assertEqual("stale", binding["classification"])
        self.assertFalse(binding["actively_bound"])
        self.assertIn("heartbeat_stale", binding["reason_codes"])
        self.assertEqual(intent["run_id"], binding["run_id"])
        self.assertIn("does_not_establish", binding)
        self.assertEqual(
            pickup._coordination_cas_sha256(stale), result["coordination_sha256"]
        )

    def _orphan_setup(
        self, *, state="assigned", heartbeat_age=3600, foreign_lease=False
    ):
        intent = self.intent()
        key = intent["required_resource_keys"][0]
        lease = self.lease(key, intent["lease_owner_id"])
        run_dir, acquisition = self.create_acquisition_journal(intent, lease)
        normalized = pickup._normalize_request(self.request())
        self.write_registry_bound_request(run_dir, normalized)
        coordination = self.coordinated_status(
            intent,
            state=state,
            heartbeat_at=self.utc_heartbeat(heartbeat_age),
            include_heartbeat=True,
        )
        registry_sha = self.default_registry_binding["identity"]["binding_sha256"]
        request = {
            "run_id": intent["run_id"],
            "expected_registry_binding_sha256": registry_sha,
            "expected_coordination_sha256": pickup._coordination_cas_sha256(coordination),
            "expected_lease_sha256": acquisition["acquisition_sha256"],
        }
        owner_lease = lease
        if foreign_lease:
            owner_lease = self.lease(key, "bureau-run:foreign")
        return intent, run_dir, acquisition, coordination, request, owner_lease, key

    def test_orphan_reconcile_coordination_cas_ignores_lease_observation_drift(
        self,
    ) -> None:
        intent, _run_dir, _acq, coordination, request, lease, _key = (
            self._orphan_setup()
        )
        first = {
            **coordination,
            "lease": {
                "status": "active-bound",
                "binding": {
                    "lease_binding_sha256": "a" * 64,
                    "observed_at_unix": 100,
                },
            },
        }
        second = {
            **coordination,
            "lease": {
                "status": "active-bound",
                "binding": {
                    "lease_binding_sha256": "b" * 64,
                    "observed_at_unix": 200,
                },
            },
        }
        request = {
            **request,
            "expected_coordination_sha256": pickup._coordination_cas_sha256(first),
        }
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {"run_id": intent["run_id"], "state": "failed"}
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[second, fail_result, terminal, terminal],
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ),
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertNotEqual(pickup._sha256(first), pickup._sha256(second))
        self.assertEqual(
            pickup._coordination_cas_sha256(first),
            pickup._coordination_cas_sha256(second),
        )
        self.assertEqual("reconciled", result["status"])

    def test_orphan_reconcile_success(self) -> None:
        intent, run_dir, _acq, coordination, request, lease, key = self._orphan_setup()
        terminal = self.coordinated_status(intent, state="failed")
        workspace = self.root / "dirty-worktree"
        workspace.mkdir()
        dirty = workspace / "note.txt"
        dirty.write_text("preserve-me", encoding="utf-8")
        fail_result = {
            "run_id": intent["run_id"],
            "state": "failed",
            "error": pickup.ORPHAN_RECONCILE_ERROR,
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, fail_result, terminal, terminal],
            ) as invoke,
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", result["status"])
        self.assertEqual(intent["run_id"], result["run_id"])
        self.assertTrue((run_dir / "orphan-reconcile.json").is_file())
        self.assertTrue((run_dir / "terminal-readback.json").is_file())
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(lease)],
        )
        fail_argv = invoke.call_args_list[1].args[0]
        self.assertIn("fail", fail_argv)
        self.assertIn(intent["run_id"], fail_argv)
        self.assertNotIn("--force", fail_argv)
        self.assertEqual("preserve-me", dirty.read_text(encoding="utf-8"))
        self.assertTrue(workspace.is_dir())

    def test_orphan_reconcile_separates_read_binding_from_fail_mutation_root(
        self,
    ) -> None:
        intent, _run_dir, _acq, coordination, request, lease, key = self._orphan_setup()
        mutation_registry_root = self.root / "bureau-control"
        mutation_registry_root.mkdir()
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {
            "run_id": intent["run_id"],
            "state": "failed",
            "error": pickup.ORPHAN_RECONCILE_ERROR,
        }
        with (
            mock.patch.object(
                pickup.bureau, "BUREAU_ROOT", mutation_registry_root
            ),
            mock.patch.object(
                pickup.bureau,
                "_prepare_registry_root",
                return_value=str(mutation_registry_root),
            ) as prepare_root,
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, fail_result, terminal, terminal],
            ) as invoke,
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", result["status"])
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(lease)],
        )
        self.assertEqual(4, invoke.call_count)
        roots = []
        for call in invoke.call_args_list:
            argv = call.args[0]
            roots.append(argv[argv.index("--root") + 1])
        self.assertEqual(str(self.registry_root), roots[0])
        self.assertEqual(str(mutation_registry_root), roots[1])
        self.assertEqual(str(self.registry_root), roots[2])
        self.assertEqual(str(self.registry_root), roots[3])
        prepare_root.assert_called_once_with(
            str(mutation_registry_root), refresh=True, mutation=True
        )

    def test_orphan_reconcile_digest_drift_is_no_op(self) -> None:
        intent, _run_dir, _acq, coordination, request, lease, _key = (
            self._orphan_setup()
        )
        drifted = {
            **coordination,
            "claim_intent_sha256": "f" * 64,
        }
        cases = [
            (
                {
                    **request,
                    "expected_registry_binding_sha256": "a" * 64,
                },
                "orphan-reconcile-registry-digest-mismatch",
            ),
            (
                {
                    **request,
                    "expected_lease_sha256": "b" * 64,
                },
                "orphan-reconcile-lease-digest-mismatch",
            ),
            (
                request,
                "orphan-reconcile-coordination-digest-mismatch",
            ),
        ]
        # registry/lease checked before invoke; coordination after status read
        with mock.patch.object(
            pickup.bureau, "_invoke_bureau", return_value=drifted
        ) as invoke:
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(cases[0][0])
            self.assertEqual(cases[0][1], raised.exception.code)
            invoke.assert_not_called()
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(cases[1][0])
            self.assertEqual(cases[1][1], raised.exception.code)
            invoke.assert_not_called()
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(cases[2][0])
            self.assertEqual(cases[2][1], raised.exception.code)
            self.assertEqual(1, invoke.call_count)

    def test_orphan_reconcile_rejects_foreign_lease(self) -> None:
        intent, _run_dir, _acq, coordination, request, foreign, _key = (
            self._orphan_setup(foreign_lease=True)
        )
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=coordination
            ) as invoke,
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=foreign
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("orphan-reconcile-foreign-lease", raised.exception.code)
        # only status read; fail never starts
        self.assertEqual(1, invoke.call_count)
        self.assertIn("claim-coordination-status", invoke.call_args.args[0])
        release.assert_not_called()

    def test_orphan_reconcile_preserves_foreign_lease_reacquired_after_expiry(
        self,
    ) -> None:
        intent, run_dir, acquisition, coordination, request, _lease, key = (
            self._orphan_setup()
        )
        original = acquisition["leases"][0]
        reacquired_at = original["expires_at_unix"] + 1
        foreign_before = {
            **self.lease(key, "controller:foreign-successor"),
            "acquired_at_unix": reacquired_at,
            "updated_at_unix": reacquired_at,
            "expires_at_unix": reacquired_at + 300,
        }
        foreign_after = dict(foreign_before)
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {
            "run_id": intent["run_id"],
            "state": "failed",
            "error": pickup.ORPHAN_RECONCILE_ERROR,
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, fail_result, terminal, terminal],
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[foreign_before, foreign_after],
            ) as inspect,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", result["status"])
        self.assertEqual(2, inspect.call_count)
        release.assert_not_called()
        self.assertEqual([key], result["release"]["preserved_resource_keys"])
        self.assertEqual([key], result["receipt"]["preserved_resource_keys"])
        self.assertEqual(foreign_before, foreign_after)
        release_result = json.loads(
            (run_dir / "release-result.json").read_text(encoding="utf-8")
        )
        self.assertEqual("no-op", release_result["status"])
        self.assertEqual([key], release_result["preserved_resource_keys"])

    def test_orphan_reconcile_retry_preserves_successor_keys_in_receipt(
        self,
    ) -> None:
        intent, run_dir, acquisition, coordination, request, _lease, key = (
            self._orphan_setup()
        )
        original = acquisition["leases"][0]
        reacquired_at = original["expires_at_unix"] + 1
        foreign = {
            **self.lease(key, "controller:foreign-successor"),
            "acquired_at_unix": reacquired_at,
            "updated_at_unix": reacquired_at,
            "expires_at_unix": reacquired_at + 300,
        }
        saved_release = {
            "schema_version": pickup.SCHEMA_VERSION,
            "status": "no-op",
            "owner_id": intent["lease_owner_id"],
            "released": [],
            "released_resource_keys": [],
            "preserved_resource_keys": [key],
        }
        pickup._write_bound_json(run_dir / "release-result.json", saved_release)
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {
            "run_id": intent["run_id"],
            "state": "failed",
            "error": pickup.ORPHAN_RECONCILE_ERROR,
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, fail_result, terminal],
            ),
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=foreign
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", result["status"])
        self.assertEqual([key], result["release"]["preserved_resource_keys"])
        self.assertEqual([key], result["receipt"]["preserved_resource_keys"])
        release.assert_not_called()

    def test_orphan_reconcile_rejects_ambiguous_foreign_lease_lineage(
        self,
    ) -> None:
        intent, _run_dir, acquisition, coordination, request, _lease, key = (
            self._orphan_setup()
        )
        original = acquisition["leases"][0]
        valid = {
            **self.lease(key, "controller:foreign-successor"),
            "acquired_at_unix": original["expires_at_unix"] + 1,
            "updated_at_unix": original["expires_at_unix"] + 1,
            "expires_at_unix": original["expires_at_unix"] + 301,
        }
        cases = {}
        overlap = dict(valid)
        overlap["acquired_at_unix"] = original["expires_at_unix"]
        overlap["updated_at_unix"] = original["expires_at_unix"]
        cases["overlap"] = overlap
        missing_acquired = dict(valid)
        missing_acquired.pop("acquired_at_unix")
        cases["missing-acquired"] = missing_acquired
        bad_updated = dict(valid)
        bad_updated["updated_at_unix"] = "invalid"
        cases["invalid-updated"] = bad_updated
        bool_expiry = dict(valid)
        bool_expiry["expires_at_unix"] = False
        cases["boolean-expiry"] = bool_expiry
        updated_at_expiry = dict(valid)
        updated_at_expiry["updated_at_unix"] = updated_at_expiry["expires_at_unix"]
        cases["updated-at-expiry"] = updated_at_expiry
        updated_after_expiry = dict(valid)
        updated_after_expiry["updated_at_unix"] = (
            updated_after_expiry["expires_at_unix"] + 1
        )
        cases["updated-after-expiry"] = updated_after_expiry
        for label, foreign in cases.items():
            with self.subTest(label=label):
                with (
                    mock.patch.object(
                        pickup.bureau, "_invoke_bureau", return_value=coordination
                    ) as invoke,
                    mock.patch.object(
                        pickup.resources, "inspect_resource", return_value=foreign
                    ),
                    mock.patch.object(
                        pickup.resources, "release_resources"
                    ) as release,
                ):
                    with self.assertRaises(pickup.BureauPickupError) as raised:
                        pickup.grabowski_bureau_pickup_orphan_reconcile(request)
                self.assertEqual(
                    "orphan-reconcile-foreign-lease", raised.exception.code
                )
                self.assertEqual(1, invoke.call_count)
                for call in invoke.call_args_list:
                    self.assertNotIn("fail", call.args[0])
                release.assert_not_called()

    def test_orphan_reconcile_rejects_historical_update_at_expiry(
        self,
    ) -> None:
        intent, run_dir, acquisition, coordination, request, _lease, key = (
            self._orphan_setup()
        )
        historical = acquisition["leases"][0]
        historical["updated_at_unix"] = historical["expires_at_unix"]
        acquisition.pop("acquisition_sha256")
        acquisition["acquisition_sha256"] = pickup._sha256(acquisition)
        request["expected_lease_sha256"] = acquisition["acquisition_sha256"]
        (run_dir / "acquisition.json").write_bytes(pickup._canonical_json(acquisition))
        reacquired_at = historical["expires_at_unix"] + 1
        foreign = {
            **self.lease(key, "controller:foreign-successor"),
            "acquired_at_unix": reacquired_at,
            "updated_at_unix": reacquired_at,
            "expires_at_unix": reacquired_at + 300,
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=coordination
            ) as invoke,
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=foreign
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("orphan-reconcile-foreign-lease", raised.exception.code)
        self.assertEqual(1, invoke.call_count)
        release.assert_not_called()

    def test_orphan_reconcile_preserves_dirty_state(self) -> None:
        intent, _run_dir, _acq, coordination, request, lease, _key = (
            self._orphan_setup()
        )
        worktree = self.root / "bureau-worktree"
        worktree.mkdir()
        branch_marker = worktree / ".branch"
        branch_marker.write_text("feature/dirty", encoding="utf-8")
        (worktree / "wip.py").write_text("print('dirty')\n", encoding="utf-8")
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {"run_id": intent["run_id"], "state": "failed"}
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, fail_result, terminal, terminal],
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ),
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", result["status"])
        self.assertEqual("feature/dirty", branch_marker.read_text(encoding="utf-8"))
        self.assertEqual("print('dirty')\n", (worktree / "wip.py").read_text())
        self.assertIn("dirty worktree content", result["receipt"]["preserves"])

    def test_orphan_prior_failure_accepts_legacy_missing_nested_status(self) -> None:
        _intent, run_dir, _acq, _coordination, request, _lease, _key = (
            self._orphan_setup()
        )
        legacy = {
            "schema_version": pickup.SCHEMA_VERSION,
            "status": "stale-runtime-blocked",
            "reason_codes": ["release-registry-identity-mismatch"],
            "effect_started": None,
            "ambiguity": None,
            "runtime_identity": {
                "compatibility": {
                    "status": "stale",
                    "mutation_allowed": False,
                },
                "claim_root": {
                    "status": "blocked",
                    "mutation_conclusion_allowed": False,
                    "claim_authority_established": False,
                },
            },
        }
        pickup._write_bound_json(run_dir / "orphan-fail-unknown.json", legacy)

        self.assertEqual(
            legacy,
            pickup._orphan_prior_failure_proves_no_effect(
                run_dir,
                observed_coordination_sha256=request["expected_coordination_sha256"],
                generation=1,
            ),
        )

    def test_orphan_prior_failure_legacy_compat_remains_fail_closed(self) -> None:
        _intent, run_dir, _acq, _coordination, request, _lease, _key = (
            self._orphan_setup()
        )
        baseline = {
            "schema_version": pickup.SCHEMA_VERSION,
            "status": "stale-runtime-blocked",
            "reason_codes": ["release-registry-identity-mismatch"],
            "effect_started": None,
            "ambiguity": None,
            "runtime_identity": {
                "compatibility": {
                    "status": "stale",
                    "mutation_allowed": False,
                },
                "claim_root": {
                    "status": "blocked",
                    "mutation_conclusion_allowed": False,
                    "claim_authority_established": False,
                },
            },
        }
        cases = [
            ("effect-started", ("effect_started",), True),
            ("ambiguity", ("ambiguity",), True),
            ("reason-codes", ("reason_codes",), ["different-reason"]),
            ("nested-status", ("runtime_identity", "status"), "different-status"),
            (
                "compatibility-status",
                ("runtime_identity", "compatibility", "status"),
                "current",
            ),
            (
                "mutation-allowed",
                ("runtime_identity", "compatibility", "mutation_allowed"),
                True,
            ),
            ("claim-status", ("runtime_identity", "claim_root", "status"), "ready"),
            (
                "mutation-conclusion",
                ("runtime_identity", "claim_root", "mutation_conclusion_allowed"),
                True,
            ),
            (
                "claim-authority",
                ("runtime_identity", "claim_root", "claim_authority_established"),
                True,
            ),
        ]
        path = run_dir / "orphan-fail-unknown.json"
        for label, field_path, value in cases:
            with self.subTest(label=label):
                payload = json.loads(json.dumps(baseline))
                target = payload
                for field in field_path[:-1]:
                    target = target[field]
                target[field_path[-1]] = value
                if path.exists():
                    path.unlink()
                pickup._write_bound_json(path, payload)
                self.assertIsNone(
                    pickup._orphan_prior_failure_proves_no_effect(
                        run_dir,
                        observed_coordination_sha256=request[
                            "expected_coordination_sha256"
                        ],
                        generation=1,
                    )
                )

    def test_orphan_reconcile_supersedes_proven_no_effect_pre_effect_after_coordination_drift(
        self,
    ) -> None:
        intent, run_dir, _acq, coordination, request, lease, key = self._orphan_setup()
        stale_runtime_blocked = {
            "schema_version": pickup.SCHEMA_VERSION,
            "status": "stale-runtime-blocked",
            "reason_codes": ["release-registry-identity-mismatch"],
            "runtime_identity": {
                "status": "stale-runtime-blocked",
                "compatibility": {
                    "status": "stale",
                    "mutation_allowed": False,
                },
                "claim_root": {
                    "status": "blocked",
                    "mutation_conclusion_allowed": False,
                    "claim_authority_established": False,
                },
            },
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, stale_runtime_blocked],
            ),
            mock.patch.object(pickup.resources, "inspect_resource", return_value=lease),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            first = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("outcome_unknown", first["status"])
        release.assert_not_called()
        primary_path = run_dir / "orphan-pre-effect.json"
        primary_before = primary_path.read_bytes()
        old_digest = request["expected_coordination_sha256"]

        drifted = json.loads(json.dumps(coordination))
        drifted["run"]["heartbeat_at"] = self.utc_heartbeat(7200)
        new_digest = pickup._coordination_cas_sha256(drifted)
        self.assertNotEqual(old_digest, new_digest)
        retry_request = {**request, "expected_coordination_sha256": new_digest}
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {
            "run_id": intent["run_id"],
            "state": "failed",
            "error": pickup.ORPHAN_RECONCILE_ERROR,
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[drifted, fail_result, terminal, terminal],
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            second = pickup.grabowski_bureau_pickup_orphan_reconcile(retry_request)
        self.assertEqual("reconciled", second["status"])
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(lease)],
        )
        self.assertEqual(primary_before, primary_path.read_bytes())
        retry_paths = list(run_dir.glob("orphan-pre-effect-retry-*.json"))
        self.assertEqual(1, len(retry_paths))
        retry = json.loads(retry_paths[0].read_text(encoding="utf-8"))
        self.assertEqual(2, retry["generation"])
        self.assertEqual("orphan-pre-effect.json", retry["supersedes_pre_effect_path"])
        self.assertEqual("stale-runtime-blocked", retry["prior_no_effect_status"])
        self.assertEqual(
            {old_digest, new_digest},
            pickup._read_orphan_pre_effect_coordination_digests(run_dir),
        )

    def test_orphan_reconcile_rejects_tampered_retry_supersession_chain(
        self,
    ) -> None:
        intent, run_dir, _acq, coordination, request, _lease, _key = self._orphan_setup()
        pickup._write_orphan_pre_effect(
            run_dir,
            run_id=intent["run_id"],
            observed_coordination_sha256=request["expected_coordination_sha256"],
            normalized=request,
        )
        pickup._write_bound_json(
            run_dir / "orphan-fail-unknown.json",
            {
                "schema_version": pickup.SCHEMA_VERSION,
                "status": "stale-runtime-blocked",
                "reason_codes": ["release-registry-identity-mismatch"],
                "runtime_identity": {
                    "status": "stale-runtime-blocked",
                    "compatibility": {
                        "status": "stale",
                        "mutation_allowed": False,
                    },
                    "claim_root": {
                        "status": "blocked",
                        "mutation_conclusion_allowed": False,
                        "claim_authority_established": False,
                    },
                },
            },
        )
        drifted = json.loads(json.dumps(coordination))
        drifted["run"]["heartbeat_at"] = self.utc_heartbeat(7200)
        new_digest = pickup._coordination_cas_sha256(drifted)
        retry_request = {**request, "expected_coordination_sha256": new_digest}
        retry_path = pickup._write_orphan_pre_effect(
            run_dir,
            run_id=intent["run_id"],
            observed_coordination_sha256=new_digest,
            normalized=retry_request,
        )
        retry = json.loads(retry_path.read_text(encoding="utf-8"))
        retry["supersedes_pre_effect_sha256"] = "f" * 64
        retry_path.write_text(json.dumps(retry, sort_keys=True) + "\n", encoding="utf-8")

        with self.assertRaises(pickup.BureauPickupError) as raised:
            pickup._read_orphan_pre_effect_coordination_digests(run_dir)
        self.assertEqual(
            "orphan-reconcile-pre-effect-supersession-invalid", raised.exception.code
        )

    def test_orphan_reconcile_does_not_supersede_ambiguous_prior_effect(
        self,
    ) -> None:
        intent, run_dir, _acq, coordination, request, lease, _key = self._orphan_setup()
        pickup._write_orphan_pre_effect(
            run_dir,
            run_id=intent["run_id"],
            observed_coordination_sha256=request["expected_coordination_sha256"],
            normalized=request,
        )
        pickup._write_bound_json(
            run_dir / "orphan-fail-unknown.json",
            {
                "schema_version": pickup.SCHEMA_VERSION,
                "status": "stale-runtime-blocked",
                "reason_codes": ["release-registry-identity-mismatch"],
                "effect_started": True,
                "ambiguity": True,
                "runtime_identity": {
                    "status": "stale-runtime-blocked",
                    "compatibility": {
                        "status": "stale",
                        "mutation_allowed": False,
                    },
                    "claim_root": {
                        "status": "blocked",
                        "mutation_conclusion_allowed": False,
                        "claim_authority_established": False,
                    },
                },
            },
        )
        drifted = json.loads(json.dumps(coordination))
        drifted["run"]["heartbeat_at"] = self.utc_heartbeat(7200)
        retry_request = {
            **request,
            "expected_coordination_sha256": pickup._coordination_cas_sha256(drifted),
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=drifted
            ) as invoke,
            mock.patch.object(pickup.resources, "inspect_resource", return_value=lease),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(retry_request)
        self.assertEqual(
            "orphan-reconcile-pre-effect-retry-unproven", raised.exception.code
        )
        self.assertEqual(1, invoke.call_count)
        self.assertNotIn("fail", invoke.call_args.args[0])
        self.assertEqual([], list(run_dir.glob("orphan-pre-effect-retry-*.json")))
        release.assert_not_called()

    def test_orphan_reconcile_response_loss_is_outcome_unknown(self) -> None:
        intent, run_dir, _acq, coordination, request, lease, _key = self._orphan_setup()
        unknown = {
            "kind": "grabowski_bureau_intake_adapter_failure",
            "code": "bureau-runtime-timeout",
            "effect_started": True,
            "ambiguity": True,
            "required_readback": [f"bureau_run:{intent['run_id']}"],
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, unknown],
            ),
            mock.patch.object(pickup.resources, "inspect_resource", return_value=lease),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("outcome_unknown", result["status"])
        self.assertTrue(result["readback_required"])
        self.assertIn(f"bureau_run:{intent['run_id']}", result["required_readback"])
        self.assertTrue((run_dir / "orphan-fail-unknown.json").is_file())
        release.assert_not_called()

    def test_orphan_reconcile_idempotent_terminal_readback(self) -> None:
        intent, run_dir, _acq, coordination, request, lease, key = self._orphan_setup()
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {"run_id": intent["run_id"], "state": "failed"}
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, fail_result, terminal, terminal],
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ),
        ):
            first = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", first["status"])
        with (
            mock.patch.object(pickup.bureau, "_invoke_bureau") as invoke,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            second = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("already-reconciled", second["status"])
        invoke.assert_not_called()
        release.assert_not_called()
        self.assertEqual(
            first["receipt"]["receipt_sha256"],
            second["receipt"]["receipt_sha256"],
        )

    def test_orphan_reconcile_accepts_renewed_lease_same_lineage(self) -> None:
        intent, _run_dir, _acq, coordination, request, lease, key = self._orphan_setup()
        renewed = dict(lease)
        renewed["updated_at_unix"] = lease["updated_at_unix"] + 120
        renewed["expires_at_unix"] = lease["expires_at_unix"] + 600
        self.assertEqual(lease["metadata_sha256"], renewed["metadata_sha256"])
        terminal = self.coordinated_status(intent, state="failed")
        fail_result = {
            "run_id": intent["run_id"],
            "state": "failed",
            "error": pickup.ORPHAN_RECONCILE_ERROR,
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[coordination, fail_result, terminal, terminal],
            ),
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[renewed, renewed, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [renewed]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", result["status"])
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(renewed)],
        )

    def test_orphan_reconcile_rejects_changed_lease_metadata_lineage(self) -> None:
        intent, _run_dir, _acq, coordination, request, lease, _key = (
            self._orphan_setup()
        )
        drifted = dict(lease)
        drifted["updated_at_unix"] = lease["updated_at_unix"] + 120
        drifted["expires_at_unix"] = lease["expires_at_unix"] + 600
        drifted["metadata_sha256"] = "f" * 64
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=coordination
            ) as invoke,
            mock.patch.object(
                pickup.resources, "inspect_resource", return_value=drifted
            ),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("orphan-reconcile-lease-metadata-drift", raised.exception.code)
        self.assertEqual(1, invoke.call_count)
        self.assertIn("claim-coordination-status", invoke.call_args.args[0])
        for call in invoke.call_args_list:
            self.assertNotIn("fail", call.args[0])
        release.assert_not_called()

    def test_orphan_reconcile_unknown_state_is_attention_fail_closed(self) -> None:
        intent, _run_dir, _acq, _coordination, request, lease, _key = (
            self._orphan_setup(state="weird-state")
        )
        coordination = self.coordinated_status(
            intent,
            state="weird-state",
            heartbeat_at=self.utc_heartbeat(3600),
            include_heartbeat=True,
        )
        request = {
            **request,
            "expected_coordination_sha256": pickup._coordination_cas_sha256(coordination),
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=coordination
            ) as invoke,
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual(
            "orphan-reconcile-execution-attention-required", raised.exception.code
        )
        self.assertIn(
            "state_unknown",
            raised.exception.details["execution_binding"]["reason_codes"],
        )
        self.assertEqual(1, invoke.call_count)
        self.assertIn("claim-coordination-status", invoke.call_args.args[0])
        for call in invoke.call_args_list:
            self.assertNotIn("fail", call.args[0])
        release.assert_not_called()

    def test_orphan_reconcile_terminal_digest_drift_blocks_release(self) -> None:
        intent, _run_dir, _acq, _coordination, request, lease, _key = (
            self._orphan_setup()
        )
        terminal = self.coordinated_status(intent, state="failed")
        stale_expected = "c" * 64
        request = {
            **request,
            "expected_coordination_sha256": stale_expected,
        }
        with (
            mock.patch.object(
                pickup.bureau, "_invoke_bureau", return_value=terminal
            ) as invoke,
            mock.patch.object(pickup.resources, "inspect_resource", return_value=lease),
            mock.patch.object(pickup.resources, "release_resources") as release,
        ):
            with self.assertRaises(pickup.BureauPickupError) as raised:
                pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual(
            "orphan-reconcile-coordination-digest-mismatch", raised.exception.code
        )
        self.assertEqual(stale_expected, raised.exception.details["expected"])
        self.assertEqual(1, invoke.call_count)
        self.assertIn("claim-coordination-status", invoke.call_args.args[0])
        for call in invoke.call_args_list:
            self.assertNotIn("fail", call.args[0])
        release.assert_not_called()

    def test_orphan_reconcile_already_terminal_accepts_current_digest(self) -> None:
        intent, run_dir, _acq, _coordination, request, lease, key = self._orphan_setup()
        terminal = self.coordinated_status(intent, state="failed")
        request = {
            **request,
            "expected_coordination_sha256": pickup._coordination_cas_sha256(terminal),
        }
        with (
            mock.patch.object(
                pickup.bureau,
                "_invoke_bureau",
                side_effect=[terminal, terminal],
            ) as invoke,
            mock.patch.object(
                pickup.resources,
                "inspect_resource",
                side_effect=[lease, lease, None],
            ),
            mock.patch.object(
                pickup.resources,
                "release_resources",
                return_value={"released": [lease]},
            ) as release,
        ):
            result = pickup.grabowski_bureau_pickup_orphan_reconcile(request)
        self.assertEqual("reconciled", result["status"])
        self.assertTrue((run_dir / "orphan-reconcile.json").is_file())
        release.assert_called_once_with(
            intent["lease_owner_id"],
            [key],
            expected_leases=[pickup._lease_snapshot(lease)],
        )
        for call in invoke.call_args_list:
            self.assertNotIn("fail", call.args[0])



if __name__ == "__main__":
    unittest.main()
