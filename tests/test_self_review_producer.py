"""End-to-end contract for genuine server task-bound self-review signing."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import ExitStack, redirect_stdout
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import grabowski_self_review_execution as execute
import grabowski_self_review_producer as producer
import grabowski_agent_workspace as workspace


class ServerReviewProducerTests(unittest.TestCase):
    def setUp(self):
        if shutil.which("ssh-keygen") is None or shutil.which("git") is None:
            self.skipTest("OpenSSH and Git required")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # V2 producer fixtures have no prior signed first-party history.
        # Keep that private registry isolated instead of accidentally reading
        # actual host sessions for a temporary Git repository.
        original_history_guard = execute._assert_no_first_party_reject_for_legacy_review

        def isolated_history_guard(binding, *, repository, root, signers, root_owned_signers):
            return original_history_guard(
                binding, repository=repository,
                root=self.root / "first-party-history",
                signers=signers, root_owned_signers=root_owned_signers,
            )

        history_patch = mock.patch.object(
            execute, "_assert_no_first_party_reject_for_legacy_review",
            side_effect=isolated_history_guard,
        )
        history_patch.start()
        self.addCleanup(history_patch.stop)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        def git(*args):
            p = subprocess.run(["git", "-C", str(self.repo), *args],
                               capture_output=True, text=True, check=True)
            return p.stdout.strip()
        git("init", "-q")
        p = self.repo / "src" / "example.py"
        p.parent.mkdir()
        p.write_text("alpha = 1\nbeta = 2\n", encoding="utf-8")
        git("add", ".")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "base")
        self.base = git("rev-parse", "HEAD")
        p.write_text("alpha = 1\nbeta = 3\n", encoding="utf-8")
        git("add", ".")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "head")
        self.head = git("rev-parse", "HEAD")
        self.raw = hashlib.sha256(b"raw-fixture").hexdigest()
        self.binding = {
            "repo": "heimgewebe/grabowski", "pr": 1649,
            "base_sha": self.base, "head_sha": self.head,
            "diff_sha256": "a" * 64,
            "review_batch_id": "b" * 32,
            "review_purpose": "pull_request",
        }
        self.bwrap = "/nix/store/" + "a" * 32 + "-bubblewrap-0.12.0/bin/bwrap"
        self.python = "/nix/store/" + "b" * 32 + "-grabowski-operator-test/bin/python3"
        self.plan = {
            "schema_version": 1, "kind": "grabowski_self_review_execution_plan",
            "binding": self.binding, "worktree": str(self.repo),
            "source_raw_diff_sha256": self.raw,
            "tasks": {
                axis: producer._task_command(
                    self.binding, axis, self.repo, bwrap=self.bwrap, python=self.python
                )
                for axis in producer.METHODS
            },
        }
        self.reports = {
            axis: {
                "summary": (
                    f"Method {axis} included an actual distinct review of the "
                    "changed target revision and method-specific negative cases. "
                    "No material findings remain after direct source inspection."
                ),
                "evidence_refs": ["src/example.py:L1-L2"],
                "material_findings": 0,
            }
            for axis in producer.METHODS
        }
        # Fixture-only V2 role attestations, NOT production semantic evidence.
        # A production review must obtain these from real authenticated V2 jobs.
        self.semantic_fixture = {
            axis: {
                "phase": {
                    "n": number, "axis": axis,
                    "summary": self.reports[axis]["summary"],
                    "evidence_refs": list(self.reports[axis]["evidence_refs"]),
                    "material_findings": 0,
                },
                "provenance": {"fixture_v2_role_unit": f"grabowski-job-{number:012x}"},
            }
            for number, axis in enumerate(producer.METHODS, start=1)
        }
        self.semantic_patch = mock.patch.object(
            execute, "verified_semantic_review_passes",
            return_value=self.semantic_fixture,
        )
        self.semantic_patch.start()
        self.addCleanup(self.semantic_patch.stop)
        self.tasks = {
            axis: f"{i:024x}" for i, axis in enumerate(producer.METHODS, start=1)
        }
        self.outcomes = self.root / "outcomes"
        self.captures = self.root / "task-output"
        self.receipts = self.root / "receipts"
        for directory in (self.outcomes, self.captures, self.receipts):
            directory.mkdir(mode=0o700)
        self.key = self.root / "key"
        command = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)]
        result = subprocess.run(command, capture_output=True, check=False)
        if result.returncode:
            self.skipTest("Cannot generate isolated test signing key")
        self.signers = self.root / "signers"
        key_data = (self.root / "key.pub").read_text().strip()
        self.signers.write_text(
            execute.PRINCIPAL + ' namespaces="' + execute.NAMESPACE + '" ' + key_data + "\n"
        )
        self.signers.chmod(0o600)
        self.db = self.root / "tasks.sqlite3"
        self.connection = sqlite3.connect(self.db)
        self.connection.execute(
            "CREATE TABLE tasks (task_id TEXT PRIMARY KEY, host TEXT, cwd TEXT, "
            "argv_json TEXT, argv_sha256 TEXT, unit TEXT, state TEXT, attempt INTEGER, "
            "lifecycle_receipt_sha256 TEXT, execution_backend TEXT, systemd_scope TEXT)"
        )
        self.now = int(time.time())
        for i, axis in enumerate(producer.METHODS, start=1):
            task_id = self.tasks[axis]
            argv = self.plan["tasks"][axis]
            digest = hashlib.sha256(
                json.dumps(argv, ensure_ascii=False, separators=(",", ":")).encode()
            ).hexdigest()
            unit = f"grabowski-task-{task_id}-a1.service"
            observation_report = {
                "schema_version": 1,
                "kind": "grabowski_trusted_source_inspection_v1",
                "axis": axis,
                "binding_sha256": execute._digest(self.binding),
                "source_raw_diff_sha256": self.raw,
                "method_kind": "deterministic-source-inspection-and-isolated-tests",
                "summary": self.reports[axis]["summary"],
                "evidence_refs": self.reports[axis]["evidence_refs"],
                "material_findings": 0,
                "measurements": {
                    "changed_paths": 1, "inspected_paths": 1,
                    "python_statements": 2, "defined_symbols": 0,
                    "json_contracts": 0,
                },
            }
            output = (
                f"source_raw_diff_sha256:{self.raw}\nRan {i+12} tests in 0.05s\n\nOK\n".encode()
                + b"\n" + execute.PHASE_OBSERVATION_PREFIX
                + execute._canonical(observation_report) + b"\n"
            )
            observation = {
                "state": "completed",
                "properties": {"Result": "success", "ExecMainStatus": "0"},
            }
            outcome = {
                "schema_version": 2, "kind": "grabowski_task_lifecycle_receipt",
                "task_id": task_id, "unit": unit, "authoritative_unit": unit,
                "execution_backend": "systemd-user", "systemd_scope": "user",
                "attempt": 1, "state": "completed",
                "argv_sha256": digest, "execution_envelope_sha256": None,
                "resource_keys": [], "observed_at_unix": self.now,
                "observation": observation,
                "observation_sha256": execute._digest(observation),
                "terminalization": {},
            }
            outcome["receipt_sha256"] = execute._digest(outcome)
            path = self.outcomes / (task_id + ".json")
            path.write_text(json.dumps(outcome, sort_keys=True, indent=2) + "\n")
            path.chmod(0o600)
            folder = self.captures / f".grabowski-task-output-{task_id}-a1"
            folder.mkdir(mode=0o700)
            for name, body in (("stdout.log", output), ("stderr.log", b"")):
                stream = folder / name
                stream.write_bytes(body)
                stream.chmod(0o600)
            self.connection.execute(
                "INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    task_id, "heim-pc", str(self.repo),
                    json.dumps(argv, ensure_ascii=False, separators=(",", ":")),
                    digest, unit, "completed", 1, outcome["receipt_sha256"],
                    "systemd-user", "user",
                ),
            )
        self.connection.commit()
        self.connection.close()
        self.db.chmod(0o600)

    def test_historical_reader_leaves_checkpointed_wal_without_sidecars(self):
        task = next(iter(self.tasks.values()))
        db = sqlite3.connect(self.db)
        try:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            db.close()
        sidecars = [Path(str(self.db) + ext) for ext in ("-wal", "-shm")]
        self.assertFalse(any(path.exists() for path in sidecars))
        before = self.db.stat()
        self.assertEqual(producer._task_row(self.db, task)["task_id"], task)
        self.assertFalse(any(path.exists() for path in sidecars))
        self.assertEqual(self.db.stat().st_mtime_ns, before.st_mtime_ns)

    def test_historical_reader_refuses_active_wal_without_changing_shared_memory(self):
        task = next(iter(self.tasks.values()))
        db = sqlite3.connect(self.db)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("UPDATE tasks SET state='failed' WHERE task_id=?", (task,))
            db.commit()
            sidecars = [Path(str(self.db) + ext) for ext in ("-wal", "-shm")]
            before = [path.read_bytes() for path in sidecars]
            self.assertTrue(before[0])
            with self.assertRaises(execute.ReviewExecutionRejected):
                producer._task_row(self.db, task)
            self.assertEqual([path.read_bytes() for path in sidecars], before)
        finally:
            db.close()

    def seal(self, phase_reports=None):
        return producer._seal_review(
            self.plan, self.tasks, phase_reports,
            key=self.key, signers=self.signers, receipts=self.receipts,
            task_db=self.db, outcomes=self.outcomes,
            capture_root=self.captures, repository=self.repo,
            root_owned_signers=False,
            source_observer=lambda repo, binding: self.raw,
        )

    def test_official_five_axis_plan_above_32k_roundtrips_privately(self):
        raw = execute._canonical(self.plan)
        self.assertGreater(len(raw), 32768)
        self.assertLessEqual(len(raw), producer.MAX_PLAN_BYTES)
        with mock.patch.object(producer, "RECEIPTS", self.receipts):
            stored = producer._store_plan(self.plan)
            self.assertEqual(stored.read_bytes(), raw)
            self.assertEqual(
                producer._load_plan(self.binding["review_batch_id"]), self.plan,
            )

    def test_official_review_plan_over_budget_fails_before_create(self):
        inflated = {
            **self.plan,
            "test_only_oversize": "X" * producer.MAX_PLAN_BYTES,
        }
        with mock.patch.object(producer, "RECEIPTS", self.receipts):
            with self.assertRaisesRegex(
                execute.ReviewExecutionRejected, "exceeds bounded private record",
            ):
                producer._store_plan(inflated)
            self.assertFalse((self.receipts / "plans").exists())

    def test_plan_cli_does_not_log_private_task_arguments(self):
        marker = "SYNTHETIC_SECRET_CANARY_NEVER_LOG"
        self.plan["tasks"]["contracts_correctness"].append(marker)
        stdout = io.StringIO()
        arguments = [
            "plan", "--repo", str(self.repo), "--base", self.base,
            "--head", self.head, "--diff", "a" * 64,
            "--bwrap", self.bwrap, "--python", self.python, "--pr", "1649",
        ]
        with (
            mock.patch.object(producer, "_require_installed_runtime"),
            mock.patch.object(producer, "plan_review", return_value=self.plan),
            mock.patch.object(producer, "_require_live_pr"),
            mock.patch.object(producer, "_store_plan", return_value=self.root / "private-plan.json"),
            redirect_stdout(stdout),
        ):
            self.assertEqual(0, producer.main(arguments))
        output = json.loads(stdout.getvalue())
        self.assertEqual("planned_not_executed", output["status"])
        self.assertNotIn(marker, stdout.getvalue())
        self.assertNotIn("tasks", output)
        self.assertNotIn("plan_path", output)
        self.assertEqual(5, output["task_count"])

    def test_first_party_cli_has_no_runtime_or_signer_input(self):
        direct_plan = {
            key: value for key, value in self.plan.items() if key != "tasks"
        }
        direct_plan["kind"] = "grabowski_first_party_review_plan"
        stdout = io.StringIO()
        arguments = [
            "plan-firstparty", "--repo", str(self.repo), "--base", self.base,
            "--head", self.head, "--diff", "a" * 64, "--pr", "1649",
        ]
        with (
            mock.patch.object(
                producer, "plan_first_party_review", return_value=direct_plan,
            ) as planner,
            mock.patch.object(producer, "_require_live_pr"),
            mock.patch.object(
                producer, "_store_plan", return_value=self.root / "private-plan.json",
            ),
            redirect_stdout(stdout),
        ):
            self.assertEqual(0, producer.main(arguments))
        output = json.loads(stdout.getvalue())
        self.assertEqual("first_party_planned_not_executed", output["status"])
        self.assertNotIn("tasks", output)
        self.assertNotIn("signer", stdout.getvalue())
        self.assertEqual(str(self.repo), str(planner.call_args.kwargs["repo"]))


    def test_prepare_firstparty_reuses_exact_request_and_preserves_committed_objects(self):
        from tools import pr_review_gate as gate

        # Remote observations are fixture seams. Managed Git identity,
        # committed objects, private plan publication and replay use real code.
        managed_root = self.root / "managed"
        managed_root.mkdir()
        canonical = managed_root / "grabowski"
        self.repo.rename(canonical)
        self.repo = canonical
        subprocess.run(["git", "-C", str(self.repo), "remote", "add",
                        "origin", "git@github.com:heimgewebe/grabowski.git"],
                       check=True)
        diff = subprocess.check_output(
            ["git", "-C", str(self.repo), "diff", self.base, self.head, "--"],
        )
        canonical = gate.canonicalize_github_pr_diff_identity(diff)
        state = {
            "repoName": "heimgewebe/grabowski", "headRepoName": "heimgewebe/grabowski",
            "pr_diff_sha256": gate.github_pr_diff_identity_sha256(diff),
            "pr_diff_text": canonical.decode("utf-8"),
            "pr": {
                "number": 1649, "state": "OPEN", "baseRefName": "main",
                "headRefOid": self.head, "baseRefOid": self.base,
                "pullFilesEvidenceComplete": True, "changedFiles": 1,
                "files": [{"path": "src/example.py"}],
                "additions": 1, "deletions": 1,
                "mergeStateStatus": "CLEAN", "mergeable": "MERGEABLE",
                "isDraft": False,
            },
            "checks": [],
        }
        request = "c" * 32
        args = ["prepare-firstparty", "--repo", str(self.repo),
                "--pr", "1649", "--request-id", request]
        with (
            mock.patch.dict(sys.modules, {"pr_review_gate": gate}),
            mock.patch.object(gate, "load_pr_state", return_value=state),
            mock.patch.object(gate, "expected_check_names_for_repo", return_value=()),
            mock.patch.object(producer, "MANAGED_REPOS_ROOT", managed_root),
            mock.patch.object(producer, "_require_live_pr") as live,
            mock.patch.object(producer, "RECEIPTS", self.receipts),
            mock.patch.object(gate.review_provenance, "RECEIPT_ROOT", self.receipts),
        ):
            # Reproduce PR290 sequence: prepare a template, then plan in the
            # same Git worktree. The template is never an untracked source file.
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(2, gate.main([
                    "--repo", str(self.repo), "--pr", "1649", "--managed-artifacts",
                    "--write-self-review-template", "template.json", "--json",
                ]))
            result = json.loads(stdout.getvalue())
            self.assertEqual("evaluated", result["execution_status"])
            self.assertTrue(Path(result["self_review_template"]["path"]).is_file())

            def run():
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(0, producer.main(args))
                return json.loads(output.getvalue())

            first = run()
            batch = first["review_batch_id"]
            plan = producer._load_plan(batch)
            path = self.receipts / "plans" / (batch + ".json")
            before = path.stat()
            self.assertEqual(first, run())
            self.assertEqual(before.st_ino, path.stat().st_ino)
            self.assertEqual(plan, producer._load_plan(batch))
            self.assertEqual(live.call_count, 4)
            self.assertEqual(b"", subprocess.check_output([
                "git", "-C", str(self.repo), "status", "--porcelain",
            ]))
            tracked = self.repo / "src/example.py"
            original = tracked.read_bytes()
            tracked.write_bytes(b"dirty working-tree content\n")
            untracked = self.repo / "genuine-source-change.txt"
            untracked.write_text("dirty", encoding="utf-8")
            try:
                self.assertEqual(first, run())
                self.assertEqual(before.st_ino, path.stat().st_ino)
                self.assertEqual(plan, producer._load_plan(batch))
                self.assertNotEqual(b"", subprocess.check_output([
                    "git", "-C", str(self.repo), "status", "--porcelain",
                ]))
                self.assertEqual(diff, subprocess.check_output([
                    "git", "-C", str(self.repo), "diff", self.base, self.head, "--",
                ]))
            finally:
                tracked.write_bytes(original)
                untracked.unlink()
            # Same request ID cannot silently mint another batch on diff drift.
            state["pr_diff_text"] = "diff --git a/x b/x\n"
            state["pr_diff_sha256"] = hashlib.sha256(state["pr_diff_text"].encode()).hexdigest()
            with self.assertRaisesRegex(execute.ReviewExecutionRejected, "identity drift"):
                producer.prepare_first_party_pr(repo=self.repo, pr=1649, request_id=request)
            self.assertEqual(plan, producer._load_plan(batch))
            self.assertEqual(1, len(list((self.receipts / "plans").glob("*.json"))))

            # A pre-plan failure must bind the request as well. No new plan
            # or changed PR diff may be silently substituted on recovery.
            other = "d" * 32
            state["pr_diff_text"] = canonical.decode("utf-8")
            state["pr_diff_sha256"] = gate.github_pr_diff_identity_sha256(diff)
            # A genuinely absent committed object is still a pre-plan error.
            loose_head = self.repo / ".git/objects" / self.head[:2] / self.head[2:]
            saved = self.root / "saved-head-object"
            loose_head.rename(saved)
            try:
                with self.assertRaisesRegex(execute.ReviewExecutionRejected,
                                            "trusted source Git probe failed"):
                    producer.prepare_first_party_pr(repo=self.repo, pr=1649, request_id=other)
            finally:
                saved.rename(loose_head)
            state["pr_diff_text"] = "diff --git a/x b/x\n"
            state["pr_diff_sha256"] = hashlib.sha256(state["pr_diff_text"].encode()).hexdigest()
            with self.assertRaisesRegex(execute.ReviewExecutionRejected, "identity drift"):
                producer.prepare_first_party_pr(repo=self.repo, pr=1649, request_id=other)
            self.assertEqual(1, len(list((self.receipts / "plans").glob("*.json"))))
            # The original intent, once its exact identity is restored,
            # can finish without touching the old batch or source checkout.
            state["pr_diff_text"] = canonical.decode("utf-8")
            state["pr_diff_sha256"] = gate.github_pr_diff_identity_sha256(diff)
            recovered = producer.prepare_first_party_pr(repo=self.repo, pr=1649, request_id=other)
            self.assertEqual(recovered["review_batch_id"], producer._preparation_batch_id(other))
            self.assertEqual(2, len(list((self.receipts / "plans").glob("*.json"))))


    def test_preparation_survives_process_exit_before_or_after_publish(self):
        for name in ("intent.json", "plan.json"):
            for after in (False, True):
                with self.subTest(name=name, after=after), tempfile.TemporaryDirectory() as root:
                    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        publish = execute._rename_private_record
                        def interrupt(*args):
                            if after:
                                publish(*args)
                            os._exit(77)
                        pid = os.fork()
                        if pid == 0:
                            with mock.patch.object(execute, "_rename_private_record", side_effect=interrupt):
                                producer._store_exact_preparation(fd, name, b"exact")
                            os._exit(99)
                        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 77)
                        producer._store_exact_preparation(fd, name, b"exact")
                        self.assertEqual(execute._private_read(fd, name, limit=100), b"exact")
                        self.assertEqual(os.stat(name, dir_fd=fd).st_nlink, 1)
                        with self.assertRaises(execute.ReviewExecutionRejected):
                            producer._store_exact_preparation(fd, name, b"changed")
                    finally:
                        os.close(fd)

    def test_concurrent_exact_preparation_has_one_complete_record(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                children = []
                for _ in range(8):
                    pid = os.fork()
                    if pid == 0:
                        try:
                            producer._store_exact_preparation(fd, "record.json", b"exact")
                        except Exception:
                            os._exit(1)
                        os._exit(0)
                    children.append(pid)
                self.assertEqual([os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
                                  for pid in children], [0] * 8)
                self.assertEqual(os.listdir(root), ["record.json"])
                self.assertEqual(execute._private_read(fd, "record.json", limit=100), b"exact")
            finally:
                os.close(fd)

    def test_replayable_plan_refuses_partial_or_symlink_record(self):
        with mock.patch.object(producer, "RECEIPTS", self.receipts):
            path = self.receipts / "plans" / (self.binding["review_batch_id"] + ".json")
            path.parent.mkdir(mode=0o700)
            path.write_bytes(b"partial")
            path.chmod(0o600)
            with self.assertRaisesRegex(execute.ReviewExecutionRejected, "identity drift"):
                producer._store_plan(self.plan, replay_exact=True)
            self.assertEqual(b"partial", path.read_bytes())
            path.unlink()
            path.symlink_to(self.repo / "src/example.py")
            with self.assertRaisesRegex(execute.ReviewExecutionRejected, "not a regular file"):
                producer._store_plan(self.plan, replay_exact=True)
            self.assertTrue(path.is_symlink())


    def test_first_party_cli_routes_postmerge_release_through_existing_plan(self):
        release = {
            "serving_release_id": "test-release-r3",
            "serving_tree": "a" * 40,
            "target_tree": "b" * 40,
        }
        plan = {key: value for key, value in self.plan.items() if key != "tasks"}
        plan["kind"] = "grabowski_first_party_review_plan"
        stdout = io.StringIO()
        command = [
            "plan-firstparty", "--repo", str(self.repo), "--base", self.base,
            "--head", self.head, "--diff", "a" * 64, "--pr", "1649",
            "--purpose", "post_merge_release",
            "--serving-release-id", release["serving_release_id"],
            "--serving-tree", release["serving_tree"],
            "--target-tree", release["target_tree"],
        ]
        with (
            mock.patch.object(
                producer, "plan_first_party_review", return_value=plan,
            ) as planner,
            mock.patch.object(producer, "_require_live_pr"),
            mock.patch.object(producer, "_store_plan"),
            redirect_stdout(stdout),
        ):
            self.assertEqual(0, producer.main(command))
        self.assertEqual("post_merge_release", planner.call_args.kwargs["purpose"])
        self.assertEqual(release, planner.call_args.kwargs["release_binding"])
        self.assertEqual(
            "first_party_planned_not_executed",
            json.loads(stdout.getvalue())["status"],
        )
        self.assertNotIn("release_binding", stdout.getvalue())

    def test_first_party_cli_refuses_release_fields_for_ordinary_pr(self):
        with (
            mock.patch.object(producer, "plan_first_party_review") as planner,
            mock.patch.object(producer, "_store_plan") as store,
            self.assertRaisesRegex(
                execute.ReviewExecutionRejected,
                "PR review may not include release fields",
            ),
        ):
            producer.main([
                "plan-firstparty", "--repo", str(self.repo), "--base", self.base,
                "--head", self.head, "--diff", "a" * 64, "--pr", "1649",
                "--serving-release-id", "unbound",
            ])
        planner.assert_not_called()
        store.assert_not_called()

    def test_first_party_seal_cli_emits_no_private_audit_path(self):
        direct_plan = {
            key: value for key, value in self.plan.items() if key != "tasks"
        }
        direct_plan["kind"] = "grabowski_first_party_review_plan"
        marker = "FIRST_PARTY_PRIVATE_AUDIT_CANARY"
        sealed = {
            "review_pass_count": 5,
            "review_audit_sha256": "e" * 64,
            "source_head": self.head,
            "audit_path": "/private/" + marker,
        }
        stdout = io.StringIO()
        with (
            mock.patch.object(producer, "_load_plan", return_value=direct_plan),
            mock.patch.object(producer, "_require_live_pr"),
            mock.patch.object(
                producer, "seal_first_party_review", return_value=sealed,
            ),
            redirect_stdout(stdout),
        ):
            self.assertEqual(0, producer.main([
                "seal-firstparty", "--batch-id", self.binding["review_batch_id"],
            ]))
        output = json.loads(stdout.getvalue())
        self.assertEqual("sealed_and_verified", output["status"])
        self.assertNotIn(marker, stdout.getvalue())
        self.assertNotIn("audit_path", output)

    def test_seal_cli_does_not_log_private_reports_or_receipt_paths(self):
        marker = "SYNTHETIC_SECRET_REPORT_CANARY_NEVER_LOG"
        stdout = io.StringIO()
        sealed = {
            "status": "sealed_and_verified",
            "review_batch_id": self.binding["review_batch_id"],
            "review_pass_count": 5, "review_audit_sha256": "f" * 64,
            "source_head": self.head, "audit_path": "/private/" + marker,
            "arbitrary_future_field": marker,
        }
        with (
            mock.patch.object(producer, "_load_plan", return_value=self.plan),
            mock.patch.object(producer, "_require_live_pr"),
            mock.patch.object(producer, "seal_review", return_value=sealed),
            redirect_stdout(stdout),
        ):
            self.assertEqual(
                0,
                producer.main([
                    "seal", "--batch-id", self.binding["review_batch_id"],
                    "--task-ids-json", json.dumps(self.tasks),
                ]),
            )
        output = json.loads(stdout.getvalue())
        self.assertEqual("sealed_and_verified", output["status"])
        self.assertEqual(self.head, output["source_head"])
        self.assertNotIn(marker, stdout.getvalue())
        self.assertNotIn("audit_path", output)
        self.assertNotIn("arbitrary_future_field", output)

    def test_every_trusted_outer_worker_uses_isolated_python_imports(self):
        for axis, argv in self.plan["tasks"].items():
            with self.subTest(axis=axis):
                self.assertEqual(
                    [self.python, "-I", "-B", "-c"], argv[-5:-1],
                )
                self.assertIn("grabowski-phase-source-inspection-v1", argv[-1])

    def test_review_suite_allowlist_is_readonly_compatible_and_distinct(self):
        self.assertEqual(
            [
                "test_review_evidence_schemas.py",
                "test_pr_review_gate_external.py",
                "test_self_review_execution.py",
                "test_self_review_producer.py",
                "test_pr_review_gate_recovery_risk_paths.py",
            ],
            [execute.METHOD_TEST_SUITE[axis] for axis in producer.METHODS],
        )

    def test_unit_fixture_v2_attestations_and_source_tasks_seal_and_verify(self):
        result = self.seal()
        self.assertEqual("sealed_and_verified", result["status"])
        self.assertEqual(5, result["review_pass_count"])
        audit = json.loads(Path(result["audit_path"]).read_text())
        self.assertEqual([x["axis"] for x in audit["review_iterations"]],
                         list(producer.METHODS))
        execute._verify(
            audit, receipts=self.receipts, outcomes=self.outcomes,
            signers=self.signers, repository=self.repo, now_unix=self.now,
            root_owned_signers=False, capture_root=self.captures,
        )

    def test_same_batch_cannot_be_sealed_twice(self):
        self.seal()
        with self.assertRaises(FileExistsError):
            self.seal()

    def test_wrong_method_argv_cannot_get_signed(self):
        self.plan["tasks"]["contracts_correctness"][-1] = "invented PASS"
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "plan task command altered"):
            self.seal()

    def test_changed_server_task_argv_fails(self):
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE tasks SET argv_sha256=? WHERE task_id=?",
            ("0"*64, self.tasks["contracts_correctness"]),
        )
        conn.commit(); conn.close()
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "origin"):
            self.seal()

    def test_failed_registered_task_cannot_get_signed(self):
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE tasks SET state=? WHERE task_id=?",
            ("failed", self.tasks["contracts_correctness"]),
        )
        conn.commit(); conn.close()
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "origin"):
            self.seal()

    def test_signed_marker_cannot_replace_real_output(self):
        path = self.captures / f".grabowski-task-output-{1:024x}-a1" / "stdout.log"
        path.write_bytes(b"PASS")
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "output did not pass"):
            self.seal()

    def test_wrong_source_head_changes_signed_plan(self):
        self.plan["binding"]["head_sha"] = "f" * 40
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "plan task command altered"):
            self.seal()

    def test_duplicate_task_id_cannot_reuse_execution(self):
        self.tasks["adversarial_countercheck"] = self.tasks["contracts_correctness"]
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "five tasks incomplete"):
            self.seal()

    def test_genuine_five_green_test_tasks_with_invented_reports_cannot_be_signed(self):
        # Real (fixture-verified) task identities, lifecycle receipts, captures
        # and test PASS must NOT turn caller-invented semantic prose into PASS.
        self.reports["security_authority_concurrency"]["summary"] = (
            "Invented green security review: all risks were inspected deeply "
            "and every concurrent authority race was ruled out by my personal "
            "assurance, despite there being no task-observed report of that work."
        )
        with self.assertRaisesRegex(
            execute.ReviewExecutionRejected, "caller-provided semantic phase reports forbidden",
        ):
            self.seal(self.reports)

    def test_five_green_source_tasks_without_authenticated_v2_reviews_block(self):
        with mock.patch.object(
            execute, "verified_semantic_review_passes",
            side_effect=execute.ReviewExecutionRejected("substantive V2 reviewer missing"),
        ):
            with self.assertRaisesRegex(
                execute.ReviewExecutionRejected, "substantive V2 reviewer missing",
            ):
                self.seal()

    def test_untriaged_findings_block_producer(self):
        self.reports["security_authority_concurrency"]["material_findings"] = 1
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "caller-provided semantic phase reports forbidden"):
            self.seal(self.reports)

    def test_fabricated_evidence_refs_block(self):
        self.reports["tests_negative_cases"]["evidence_refs"] = ["nonexistent"]
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "caller-provided semantic phase reports forbidden"):
            self.seal(self.reports)

    def test_invalid_signing_key_permissions_block(self):
        self.key.chmod(0o644)
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "signing key unsafe"):
            self.seal()

    def test_wrong_signer_namespace_blocks(self):
        raw = self.signers.read_text()
        self.signers.write_text(raw.replace(execute.NAMESPACE, "different-namespace"))
        self.signers.chmod(0o600)
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "signature not authentic"):
            self.seal()

    def test_mutated_private_capture_fails_even_if_task_was_successful(self):
        path = self.captures / f".grabowski-task-output-{1:024x}-a1" / "stderr.log"
        path.write_bytes(b"unrecorded error")
        with self.assertRaisesRegex(execute.ReviewExecutionRejected, "output did not pass"):
            self.seal()


class WriterReleaseTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.argv = ["/new/python3", "-m", "grabowski_agent_writer",
                     "--repository", "/work", "--", "writer", "original"]
        self.old = ["/old/python3", *self.argv[1:]]
        self.digest = workspace._task_argv_sha256(self.old)
        self.task = "a" * 24
        self.manifest = {"writer_worktree": "/work"}
        self.recorded = self.stack.enter_context(mock.patch.object(
            producer, "_candidate_recorded_task_argv", return_value=self.old,
        ))
        self.evidence = self.stack.enter_context(mock.patch.object(
            producer, "_candidate_task_evidence",
        ))

    def verify(self, **kwargs):
        return workspace._observed_writer_argv_sha256(
            self.manifest, self.task, self.argv,
            expected_digest=self.digest, **kwargs,
        )

    def legacy(self):
        manifest = {
            "writer_worktree": "/work", "tasks": {"writer": self.task},
            "commands": {"writer": ["writer", "original"]},
            "expected_base_head": "a" * 40, "writer_branch": "topic",
            "scope": {"allowed_paths": ["one.py"]},
        }
        self.stack.enter_context(mock.patch.object(
            workspace, "_role_receipt_path", return_value=Path("/receipt"),
        ))
        self.old = workspace._writer_task_argv(manifest, python_executable="/old/python3")
        self.recorded.return_value = self.old
        self.digest = workspace._task_argv_sha256(self.old)
        manifest["collection"] = {"writer_task": {
            "task_id": self.task, "argv_sha256": self.digest,
        }}
        return manifest

    def test_legacy_history_with_verified_outcome(self):
        manifest = self.legacy()
        self.assertEqual(workspace._writer_attempts(manifest)[0]["task_argv_sha256"], self.digest)
        self.assertEqual(workspace._effective_writer_attempt(manifest)["task_argv_sha256"], self.digest)

    def test_legacy_unavailable_history_is_visible_but_not_usable(self):
        manifest = self.legacy()
        for source in (self.recorded, self.evidence):
            with self.subTest(source=source):
                source.side_effect = ValueError("unavailable")
                attempt = workspace._writer_attempts(manifest)[0]
                self.assertEqual(attempt["task_id"], self.task)
                self.assertIsNone(attempt["task_argv_sha256"])
                with self.assertRaises(workspace.AgentWorkspaceError):
                    workspace._effective_writer_attempt(manifest)
                source.side_effect = None

    def test_reuse_keeps_all_runtime_mismatches(self):
        manifest = self.legacy()
        directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        plan = {"workspace_id": "test", "resources": {"owner_id": "owner", "lease_keys": []},
                "session_name": "session"}
        fingerprint = workspace._sha256_json(plan)
        manifest.update(plan, schema_version=workspace.SCHEMA_VERSION,
                        plan_sha256=fingerprint, pane_ids={})
        task = {"task_id": self.task, "state": "completed", "cwd": "/work",
                "host": workspace.AGENT_WORKSPACE_TASK_HOST, "argv_sha256": self.digest}
        for name, result in (
            ("_optional_state", None), ("_plan_from_manifest", plan),
            ("_create_completion_errors", []), ("_lane_backed", False),
            ("_lane_binding_status", {"valid": True}), ("_tmux_has_session", True),
            ("_tmux_pane_ids", set()), ("_task_public", task),
            ("_writer_create_identity", {"writer_branch_matches": True,
                                         "writer_head": manifest["expected_base_head"]}),
        ):
            stub = self.stack.enter_context(mock.patch.object(workspace, name, return_value=result))
            if name == "_optional_state":
                stub.side_effect = lambda path: manifest if path.name == "manifest.json" else None
        self.stack.enter_context(mock.patch.object(workspace.resources, "list_resources", return_value=[]))

        def errors():
            result = workspace._existing_workspace_response(
                directory=directory, plan=plan, plan_sha256=fingerprint,
            )
            self.assertFalse(result["idempotent"])
            return set(result["runtime_errors"])

        task["argv_sha256"] = "0" * 64
        self.assertEqual(errors(), {"writer_task_argv_mismatch"})
        task["argv_sha256"] = self.digest
        self.evidence.side_effect = ValueError("untrusted")
        self.assertEqual(errors(), {"writer_task_argv_mismatch"})
        task.update(host="other", cwd="/different")
        self.assertEqual(errors(), {"writer_task_argv_mismatch", "writer_task_host_mismatch",
                                    "writer_task_cwd_mismatch"})

    def test_completed_original(self):
        before = self.argv.copy()
        self.assertEqual(self.verify(), self.digest)
        self.assertEqual(self.argv, before)
        self.recorded.assert_called_once_with(self.task, module="grabowski_agent_writer")
        self.evidence.assert_called_once_with(self.task, self.digest, Path("/work"))

    def test_different_command_or_scope(self):
        for index in (2, 4, 7):
            with self.subTest(index=index), mock.patch.object(
                self, "argv", self.argv[:index] + ["changed"] + self.argv[index + 1:],
            ):
                with self.assertRaises(workspace.AgentWorkspaceError):
                    self.verify()
        self.evidence.assert_not_called()

    def test_wrong_digest(self):
        self.digest = "0" * 64
        with self.assertRaises(workspace.AgentWorkspaceError):
            self.verify()
        self.evidence.assert_not_called()

    def test_missing_or_untrusted_outcome(self):
        self.evidence.side_effect = ValueError("unverified")
        with self.assertRaises(workspace.AgentWorkspaceError):
            self.verify()

    def test_missing_server_record(self):
        self.recorded.side_effect = OSError("no record")
        with self.assertRaises(workspace.AgentWorkspaceError):
            self.verify()
        self.evidence.assert_not_called()

    def test_independent_explicit_interpreter_never_overridden(self):
        self.assertEqual(self.verify(pinned=self.argv[0]), workspace._task_argv_sha256(self.argv))
        self.recorded.assert_not_called()

    def test_no_read_for_same_release(self):
        self.digest = workspace._task_argv_sha256(self.argv)
        self.assertEqual(self.verify(), self.digest)
        self.recorded.assert_not_called()


if __name__ == "__main__":
    unittest.main()
