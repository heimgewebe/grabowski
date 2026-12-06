from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import sqlite3
import time
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


class _FakeFastMCP:
    def __init__(self, *args, **kwargs):
        pass

    def tool(self, *args, **kwargs):
        return lambda function: function


class _FakeToolAnnotations:
    def __init__(self, **kwargs):
        self.values = kwargs


if "mcp" not in sys.modules:
    fake_mcp = types.ModuleType("mcp")
    fake_server = types.ModuleType("mcp.server")
    fake_fastmcp = types.ModuleType("mcp.server.fastmcp")
    fake_types = types.ModuleType("mcp.types")
    fake_fastmcp.FastMCP = _FakeFastMCP
    fake_types.ToolAnnotations = _FakeToolAnnotations
    sys.modules["mcp"] = fake_mcp
    sys.modules["mcp.server"] = fake_server
    sys.modules["mcp.server.fastmcp"] = fake_fastmcp
    sys.modules["mcp.types"] = fake_types


import grabowski_checkouts as checkouts
import grabowski_operator_obligation as obligations
import grabowski_work_admission as work_admission

_review_source_paths_real = checkouts._review_source_paths


class CheckoutLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repo"
        self.checkout = self.root / "worktrees" / "topic"
        self.checkout_db = self.root / "state" / "checkouts.sqlite3"
        self.archive_root = self.root / "state" / "archives"
        self.resource_db = self.root / "state" / "resources.sqlite3"
        self.task_db = self.root / "state" / "tasks.sqlite3"
        self.repo.mkdir()
        self._git("init", "-b", "main")
        self._git("config", "user.name", "Grabowski Test")
        self._git("config", "user.email", "grabowski@example.invalid")
        (self.repo / "README.md").write_text("initial\n", encoding="utf-8")
        self._git("add", "README.md")
        self._git("commit", "-m", "initial")
        self.head = self._git("rev-parse", "HEAD").stdout.strip()
        self._git("worktree", "add", "-b", "topic", str(self.checkout), "HEAD")

        self.patches = [
            patch.object(checkouts, "CHECKOUT_DB", self.checkout_db),
            patch.object(checkouts, "ARCHIVE_ROOT", self.archive_root),
            patch.object(checkouts, "CHECKOUT_LOCK", self.root / "state" / "checkouts.lock"),
            patch.object(
                checkouts,
                "AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK",
                self.root / "state" / "runtime-deploy-schedule.lock",
            ),
            patch.object(checkouts.resources, "RESOURCE_DB", self.resource_db),
            patch.object(checkouts.tasks, "TASK_DB", self.task_db),
            patch.object(checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            patch.object(checkouts.operator, "_require_operator_mutation"),
            patch.object(checkouts.operator, "_require_operator_capability"),
            patch.object(checkouts.base, "_append_audit"),
            patch.object(checkouts, "_processes_under", return_value=[]),
            patch.object(checkouts, "_review_source_paths", return_value=set()),
            patch.dict(
                os.environ,
                {
                    "GRABOWSKI_OPERATOR_OBLIGATION_ROOT": str(
                        self.root / "state" / "operator-obligations"
                    )
                },
            ),
            patch.object(obligations.alert_outbox, "enqueue_and_schedule"),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self) -> None:
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def _git(self, *arguments: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(cwd or self.repo), *arguments],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_live_lease_snapshot_retries_one_transient_wal_change(self) -> None:
        from contextlib import closing, contextmanager

        with closing(checkouts.resources._database()) as connection:
            connection.execute("SELECT 1 FROM leases").fetchone()
        original = checkouts.resources._resource_readonly_snapshot
        attempts: list[int] = []

        @contextmanager
        def checkpointed_once():
            attempts.append(1)
            if len(attempts) == 1:
                raise checkouts.resources.ResourceSchemaInventoryChanged(
                    "Store changed while schema inventory was read; retry inventory"
                )
            with original() as connection:
                yield connection

        with patch.object(checkouts.resources, "_resource_readonly_snapshot", checkpointed_once):
            self.assertEqual(checkouts._live_checkout_lease_keys(now=int(time.time())), {})
        self.assertEqual(len(attempts), 2)

        attempts.clear()

        @contextmanager
        def checkpointed_twice():
            attempts.append(1)
            if len(attempts) < 3:
                raise checkouts.resources.ResourceSchemaInventoryChanged(
                    "Second WAL turnover during checkout live-lease read"
                )
            with original() as connection:
                yield connection

        with (
            patch.object(checkouts.resources, "_resource_readonly_snapshot", checkpointed_twice),
            patch.object(checkouts.time, "sleep") as pause,
        ):
            self.assertEqual(checkouts._live_checkout_lease_keys(now=int(time.time())), {})
        self.assertEqual(len(attempts), 3)
        self.assertEqual([call.args[0] for call in pause.call_args_list], [0.04, 0.08])

        attempts.clear()

        @contextmanager
        def persistently_changed():
            attempts.append(1)
            raise checkouts.resources.ResourceSchemaInventoryChanged(
                "Store changed while schema inventory was read; retry inventory"
            )
            yield  # generator contract, unreachable

        with patch.object(checkouts.resources, "_resource_readonly_snapshot", persistently_changed):
            with self.assertRaises(checkouts.resources.ResourceSchemaInventoryChanged):
                checkouts._live_checkout_lease_keys(now=int(time.time()))
        self.assertEqual(len(attempts), 3)

    def test_live_lease_snapshot_does_not_retry_permission_error(self) -> None:
        from contextlib import closing, contextmanager

        with closing(checkouts.resources._database()) as connection:
            connection.execute("SELECT 1 FROM leases").fetchone()
        attempts: list[int] = []

        @contextmanager
        def denied():
            attempts.append(1)
            raise PermissionError("no snapshot permission")
            yield

        with patch.object(checkouts.resources, "_resource_readonly_snapshot", denied):
            with self.assertRaises(PermissionError):
                checkouts._live_checkout_lease_keys(now=int(time.time()))
        self.assertEqual(attempts, [1])

    def test_rereserving_stale_checkout_cannot_exceed_live_capacity(self) -> None:
        """Reacquiring a lease for a retained row must not create a 17th writer."""
        common_dir = self._common_dir()
        until = int(time.time()) + 3600
        live_leases: dict[str, str] = {}

        def reserve(name: str) -> dict[str, object]:
            return checkouts._reserve_checkout_lifecycle(
                repo_common_dir=common_dir,
                repo_path=self.repo,
                checkout_path=self.root / "worktrees" / f"returning-{name}",
                owner_id=f"owner-{name}",
                purpose=f"returning checkout {name}",
                source_kind="work_lane",
                source_id=f"returning-{name}",
                artifact_class="implementation-worktree",
                retention_until_unix=until,
                expected_head=self.head,
                expected_branch=f"returning-{name}",
            )

        with (
            patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 1),
            patch.object(
                checkouts, "_live_checkout_lease_keys",
                side_effect=lambda *, now: dict(live_leases),
            ),
        ):
            stale = reserve("stale")
            competitor = reserve("competitor")
            live_leases[f"path:{competitor['checkout_path']}"] = "owner-competitor"
            # The retained checkout only begins consuming capacity now.
            live_leases[f"path:{stale['checkout_path']}"] = "owner-stale"
            with checkouts._database() as connection:
                observed_count = checkouts._active_creation_count(
                    connection, repo_common_dir=common_dir,
                    exclude_checkout_key=stale["checkout_key"],
                    now=int(time.time()), live_leases=live_leases,
                )
            self.assertEqual(observed_count, 1, f"lease rows: {live_leases!r}")
            with self.assertRaisesRegex(RuntimeError, "active checkout limit reached"):
                reserve("stale")

    def test_parallel_checkout_reservations_never_admit_seventeenth_live_lease(self) -> None:
        """Force the 15/16 stale-lease schedule without timing-dependent sleeps.

        Resource lease evidence is simulated, but concurrent checkout
        admissions use separate real SQLite connections and writer locks.
        """
        import threading

        common_dir = self._common_dir()
        until = int(time.time()) + 3600

        def reserve(index: str) -> dict[str, object]:
            return checkouts._reserve_checkout_lifecycle(
                repo_common_dir=common_dir,
                repo_path=self.repo,
                checkout_path=self.root / "worktrees" / f"race-{index}",
                owner_id=f"race-owner-{index}",
                purpose=f"race admission {index}",
                source_kind="work_lane",
                source_id=f"race-{index}",
                artifact_class="implementation-worktree",
                retention_until_unix=until,
                expected_head=self.head,
                expected_branch=f"race-{index}",
            )

        leases: dict[str, str] = {}
        for index in range(15):
            binding = reserve(str(index))
            leases[f"path:{binding['checkout_path']}"] = f"race-owner-{index}"
        leases[f"path:{self.root / 'worktrees' / 'race-A'}"] = "race-owner-A"

        a_snapshot_seen = threading.Event()
        b_finished = threading.Event()
        a_was_locked: list[bool] = []
        successes: list[str] = []
        failures: list[BaseException] = []

        def controlled_snapshot(*, now: int) -> dict[str, str]:
            del now
            observed = dict(leases)
            if threading.current_thread().name == "race-admission-A":
                probe = sqlite3.connect(self.checkout_db, timeout=0)
                try:
                    try:
                        probe.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as exc:
                        if "locked" not in str(exc):
                            raise
                        admission_lock_held = True
                    else:
                        admission_lock_held = False
                    finally:
                        probe.rollback()
                finally:
                    probe.close()
                a_was_locked.append(admission_lock_held)
                a_snapshot_seen.set()
                if not admission_lock_held:
                    if not b_finished.wait(5):
                        raise AssertionError("B did not finish before stale A snapshot")
            return observed

        def acquire_a() -> None:
            try:
                reserve("A")
            except BaseException as exc:
                failures.append(exc)
            else:
                successes.append("A")

        with patch.object(
            checkouts, "_live_checkout_lease_keys", side_effect=controlled_snapshot
        ):
            a = threading.Thread(target=acquire_a, name="race-admission-A", daemon=True)
            a.start()
            self.assertTrue(a_snapshot_seen.wait(5), "A never sampled leases")
            try:
                # B acquires its exact lease after A has sampled the store.
                leases[f"path:{self.root / 'worktrees' / 'race-B'}"] = "race-owner-B"
                try:
                    reserve("B")
                except RuntimeError as exc:
                    failures.append(exc)
                else:
                    successes.append("B")
            finally:
                b_finished.set()
            a.join(5)

        self.assertFalse(a.is_alive(), "A admission did not terminate")
        self.assertEqual(len(successes), 1, f"two writers admitted: {successes}")
        self.assertEqual(len(failures), 1, f"expected one capacity rejection: {failures}")
        self.assertIn("active checkout limit", str(failures[0]))
        self.assertEqual(a_was_locked, [True])
        connection = checkouts._database()
        try:
            rows = connection.execute(
                "SELECT owner_id, checkout_path FROM lifecycle_bindings "
                "WHERE repo_common_dir=? AND phase='active'",
                (str(common_dir),),
            ).fetchall()
        finally:
            connection.close()
        actual_live = sum(
            leases.get(f"path:{row['checkout_path']}") == row["owner_id"]
            for row in rows
        )
        self.assertEqual(actual_live, 16)
        self.assertEqual(len(rows), 16)

    def test_checkout_reservation_pins_lease_snapshot_under_sqlite_write_lock(self) -> None:
        # A snapshot taken before BEGIN IMMEDIATE can omit another lane's
        # committed live leases even after its lifecycle row becomes visible.
        # Probe the *second* SQLite connection: it must be denied the writer
        # lock while the admission routine reads its resource lease snapshot.
        initialized = checkouts._database()
        initialized.close()
        observed = []

        def snapshot_after_admission_lock(*, now: int) -> dict[str, str]:
            self.assertIsInstance(now, int)
            probe = sqlite3.connect(self.checkout_db, timeout=0)
            try:
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    probe.execute("BEGIN IMMEDIATE")
            finally:
                probe.rollback()
                probe.close()
            observed.append("checkout-write-lock-held")
            return {}

        target = self.root / "worktrees" / "serialized-admission"
        with patch.object(
            checkouts, "_live_checkout_lease_keys",
            side_effect=snapshot_after_admission_lock,
        ) as lease_snapshot:
            result = checkouts._reserve_checkout_lifecycle(
                repo_common_dir=self._common_dir(),
                repo_path=self.repo,
                checkout_path=target,
                owner_id="owner-a",
                purpose="verify serialized capacity lease snapshot",
                source_kind="bureau_task",
                source_id="CAPACITY-RACE-P2",
                artifact_class="operator_worktree",
                retention_until_unix=int(time.time()) + 3600,
                expected_head=self.head,
                expected_branch="feat/serialized-admission",
            )
        self.assertEqual(observed, ["checkout-write-lock-held"])
        lease_snapshot.assert_called_once()
        self.assertEqual(result["owner_id"], "owner-a")

    def test_operation_lock_deadline_uses_nonblocking_bounded_wait(self) -> None:
        lock_attempt = checkouts.fcntl.LOCK_EX | checkouts.fcntl.LOCK_NB
        calls: list[int] = []

        def flock(_descriptor: int, operation: int) -> None:
            calls.append(operation)
            if operation == lock_attempt:
                raise BlockingIOError
            self.fail(f"unexpected flock operation: {operation}")

        with (
            patch.object(checkouts.fcntl, "flock", side_effect=flock),
            patch.object(
                checkouts.time,
                "monotonic",
                side_effect=[0.0, 1.0],
            ),
            patch.object(checkouts.time, "sleep") as sleep,
            self.assertRaisesRegex(
                RuntimeError,
                "Checkout operation lock deadline exceeded",
            ),
        ):
            with checkouts._operation_lock(deadline_monotonic=1.0):
                self.fail("deadline-bounded checkout lock must not be acquired")

        self.assertEqual(calls, [lock_attempt])
        sleep.assert_called_once_with(
            checkouts.CHECKOUT_OPERATION_LOCK_POLL_SECONDS
        )

    def _publish_remote(self) -> None:
        """Make the current heads visible on local origin remote-tracking refs.

        The test environment blocks direct pushes to main, so remote-tracking
        refs are written with update-ref after a bare origin is available.
        """
        origin = self.root / "origin.git"
        if not origin.exists():
            subprocess.run(
                ["git", "init", "--bare", str(origin)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self._git("remote", "add", "origin", str(origin))
        head = self._git("rev-parse", "HEAD").stdout.strip()
        topic = self._git("rev-parse", "topic").stdout.strip()
        self._git("update-ref", "refs/remotes/origin/main", head)
        self._git("update-ref", "refs/remotes/origin/topic", topic)

    def _archive(self, *, aged: bool = True) -> dict[str, object]:
        result = checkouts.grabowski_checkout_archive(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            "temporary review checkout",
            int(time.time()) + 3600,
            self.head,
            "topic",
        )
        if aged:
            archive = result["archive"]
            assert isinstance(archive, dict)
            created_at = (
                int(time.time()) - checkouts.CHECKOUT_CLEANUP_GRACE_SECONDS - 1
            )
            with checkouts._database() as connection:
                connection.execute(
                    "UPDATE archives SET created_at_unix=? WHERE archive_id=?",
                    (created_at, archive["archive_id"]),
                )
                connection.execute(
                    "UPDATE retention SET retention_until_unix=? WHERE checkout_key=?",
                    (created_at, archive["checkout_key"]),
                )
                connection.execute(
                    "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                    (created_at, archive["checkout_key"]),
                )
                connection.commit()
            archive["created_at_unix"] = created_at
            archive["retention_until_unix"] = created_at
        return result

    def _expire_uncertainty_lease(self, fence: dict[str, object]) -> None:
        with checkouts.resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=? WHERE owner_id=?",
                (int(time.time()) - 1, fence["lease_owner_id"]),
            )
            connection.commit()

    def _partial_archive_after_manifest_without_db(
        self,
        *,
        managed: bool = True,
        retention_until_unix: int | None = None,
        advance_managed_checkout: bool = False,
        source_kind: str = "bureau_task",
        source_id: str = "GRABOWSKI-OPERATOR-SURFACE-V1-T095",
        completed_retained: bool = False,
        blocked_followup_reconciliation: bool = False,
    ) -> dict[str, object]:
        archive_head = self.head
        if managed:
            managed_binding = self._managed_binding(
                owner="owner-a",
                source_kind=source_kind,
                source_id=source_id,
            )
            if completed_retained:
                checkouts._mark_checkout_completed_retained(
                    checkout_key=str(managed_binding["checkout_key"]),
                    owner_id="owner-a",
                    expected_head=self.head,
                    expected_branch="topic",
                )
                if blocked_followup_reconciliation:
                    self._record_terminal_reconciliation(
                        managed_binding,
                        terminal_state="blocked_with_durable_followup",
                        lease_release_ready=False,
                    )
            if advance_managed_checkout:
                self._git(
                    "commit",
                    "--allow-empty",
                    "-m",
                    "advance managed checkout",
                    cwd=self.checkout,
                )
                archive_head = self._git(
                    "rev-parse", "HEAD", cwd=self.checkout
                ).stdout.strip()
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        real_database = checkouts._database
        real_write = checkouts._write_json_evidence
        manifest_written = [False]

        def write_and_mark(path, payload):
            real_write(path, payload)
            manifest_written[0] = True

        def database_after_manifest():
            if manifest_written[0]:
                raise sqlite3.OperationalError(
                    "simulated archive database failure after manifest"
                )
            return real_database()

        with (
            patch.object(checkouts, "_write_json_evidence", side_effect=write_and_mark),
            patch.object(checkouts, "_database", side_effect=database_after_manifest),
        ):
            with self.assertRaisesRegex(
                sqlite3.OperationalError,
                "database failure after manifest",
            ):
                checkouts.grabowski_checkout_archive(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    "partial archive completion fixture",
                    (
                        int(time.time()) + 3600
                        if retention_until_unix is None
                        else retention_until_unix
                    ),
                    archive_head,
                    "topic",
                    expected_physical_identity=expected_identity,
                )
        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1)
        fence = fences[0]
        self._expire_uncertainty_lease(fence)
        return fence

    def _strand_recovery_lease_after_archive_commit(
        self,
    ) -> tuple[dict[str, object], str]:
        fence = self._partial_archive_after_manifest_without_db()
        real_release = checkouts.resources.release_resources
        stranded_owner = [None]

        def fail_recovery_release(owner_id, resource_keys, **kwargs):
            if str(owner_id).startswith("checkout-reconcile:"):
                stranded_owner[0] = str(owner_id)
                raise RuntimeError("simulated recovery release crash")
            return real_release(owner_id, resource_keys, **kwargs)

        with patch.object(
            checkouts.resources,
            "release_resources",
            side_effect=fail_recovery_release,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "simulated recovery release crash",
            ):
                checkouts.grabowski_checkout_uncertainty_reconcile(
                    fence["fence_id"],
                    "reconcile-checkout-operation-outcome",
                )
        owner = stranded_owner[0]
        self.assertIsInstance(owner, str)
        archive = checkouts._load_archive(fence["operation_id"])
        self.assertEqual(archive["head"], self.head)
        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)
        with checkouts.resources._database() as connection:
            rows = connection.execute(
                "SELECT * FROM leases WHERE owner_id=? ORDER BY resource_key",
                (owner,),
            ).fetchall()
        self.assertEqual(
            {row["resource_key"] for row in rows},
            set(fence["resource_keys"]),
        )
        return fence, owner


    def _insert_running_task(
        self, *, marker: str, cwd: Path, resource_keys: list[str]
    ) -> None:
        with checkouts.tasks._database() as connection:
            connection.execute(
                """
                INSERT INTO tasks(
                    task_id, host, unit, attempt, state, resume_policy,
                    argv_json, argv_sha256, cwd, runtime_seconds,
                    cpu_weight, io_weight, memory_max_bytes,
                    created_at_unix, updated_at_unix, launcher_json,
                    last_observation_json, resource_keys_json, lease_owner_id
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    marker * 24,
                    "local",
                    "grabowski-task-" + marker * 24 + "-a1.service",
                    1,
                    "running",
                    "manual",
                    '["/bin/true"]',
                    "f" * 64,
                    str(cwd),
                    60,
                    100,
                    100,
                    None,
                    int(time.time()),
                    int(time.time()),
                    "{}",
                    None,
                    json.dumps(resource_keys),
                    "task:" + marker * 24,
                ),
            )
            connection.commit()

    def _common_dir(self) -> Path:
        raw = Path(self._git("rev-parse", "--git-common-dir").stdout.strip())
        return (self.repo / raw).resolve() if not raw.is_absolute() else raw.resolve()

    def _managed_binding(
        self,
        *,
        owner: str = "owner-a",
        retention_seconds: int = 3600,
        source_kind: str = "bureau_task",
        source_id: str = "GRABOWSKI-OPERATOR-SURFACE-V1-T095",
    ) -> dict[str, object]:
        common_dir = self._common_dir()
        retained_until = int(time.time()) + retention_seconds
        binding = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=self.checkout,
            owner_id=owner,
            purpose="managed lifecycle fixture",
            source_kind=source_kind,
            source_id=source_id,
            artifact_class="implementation_worktree",
            retention_until_unix=retained_until,
            expected_head=self.head,
            expected_branch="topic",
        )
        checkouts._upsert_retention(
            checkout_key=str(binding["checkout_key"]),
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=self.checkout,
            owner_id=owner,
            purpose="managed lifecycle fixture",
            retention_until_unix=retained_until,
            expected_head=self.head,
            expected_branch="topic",
        )
        return binding

    def _record_terminal_reconciliation(
        self,
        binding: dict[str, object],
        *,
        terminal_state: str,
        lease_release_ready: bool,
    ) -> dict[str, object]:
        checkout_key = str(binding["checkout_key"])
        lifecycle = checkouts._strict_lifecycle_binding(checkout_key)
        self.assertIsNotNone(lifecycle)
        assert lifecycle is not None
        retention = checkouts._retention_records([checkout_key])[checkout_key]
        source = lifecycle["source"]
        self.assertIsInstance(source, dict)
        source_core = {
            "schema_version": 1,
            "kind": "work_lane",
            "source_id": source["id"],
            "terminal_state": terminal_state,
            "lease_release_ready": lease_release_ready,
        }
        if terminal_state == "blocked_with_durable_followup":
            source_core["checkout_key"] = checkout_key
        source_evidence = {
            **source_core,
            "evidence_sha256": checkouts._sha256_json(source_core),
        }
        preview_sha256 = checkouts._sha256_json(
            {"checkout_key": checkout_key, "terminal_state": terminal_state}
        )
        receipt_core = {
            "schema_version": 1,
            "kind": "checkout_terminal_reconciliation_receipt",
            "checkout_key": checkout_key,
            "reconciliation_mode": "present_retained",
            "checkout_preserved": True,
            "owner_id": lifecycle["owner_id"],
            "binding_after": lifecycle,
            "binding_after_sha256": checkouts._sha256_json(lifecycle),
            "retention_after": retention,
            "retention_after_sha256": checkouts._sha256_json(retention),
            "source_evidence": source_evidence,
            "source_evidence_sha256": source_evidence["evidence_sha256"],
            "preview_sha256": preview_sha256,
        }
        receipt = {
            **receipt_core,
            "receipt_sha256": checkouts._sha256_json(receipt_core),
        }
        now = int(time.time())
        with checkouts._database() as connection:
            connection.execute(
                """
                INSERT INTO terminal_reconciliations(
                    checkout_key, owner_id, binding_before_sha256,
                    retention_sha256, source_evidence_json,
                    source_evidence_sha256, preview_sha256,
                    preview_created_at_unix, applied_at_unix,
                    receipt_json, receipt_sha256
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    checkout_key,
                    lifecycle["owner_id"],
                    checkouts._sha256_json(lifecycle),
                    checkouts._sha256_json(retention),
                    checkouts._canonical_json(source_evidence),
                    source_evidence["evidence_sha256"],
                    preview_sha256,
                    now,
                    now,
                    checkouts._canonical_json(receipt),
                    receipt["receipt_sha256"],
                ),
            )
            connection.commit()
        return receipt

    def _repo_path_drift_managed_checkout(self) -> dict[str, object]:
        binding = self._managed_binding(owner="owner-a")
        self._publish_remote()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET repo_path=? WHERE checkout_key=?",
                (str(self.checkout.resolve()), binding["checkout_key"]),
            )
            connection.commit()
        return binding

    def _retention_repo_path_drift_managed_checkout(self) -> dict[str, object]:
        binding = self._managed_binding(owner="owner-a")
        self._publish_remote()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET repo_path=? WHERE checkout_key=?",
                (str(self.checkout.resolve()), binding["checkout_key"]),
            )
            connection.commit()
        return binding

    def _completed_owner_drift(self) -> dict[str, object]:
        binding = self._managed_binding(owner="owner-a")
        checkouts._mark_checkout_completed_retained(
            checkout_key=str(binding["checkout_key"]),
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET owner_id='owner-b' WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.commit()
        return binding

    def test_active_checkout_limit_configuration_is_bounded(self) -> None:
        self.assertEqual(
            checkouts._configured_active_checkout_limit({}),
            checkouts.DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO,
        )
        self.assertEqual(
            checkouts._configured_active_checkout_limit(
                {checkouts.ACTIVE_CHECKOUT_LIMIT_ENV: "20"}
            ),
            20,
        )
        self.assertEqual(
            checkouts._configured_active_checkout_limit(
                {
                    checkouts.ACTIVE_CHECKOUT_LIMIT_ENV: str(
                        checkouts.MAX_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO
                    )
                }
            ),
            checkouts.MAX_CONFIGURABLE_ACTIVE_CHECKOUTS_PER_REPO,
        )
        for raw in ("", "0", "1", "8", "257", " 16", "16 ", "+16", "16.0"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                checkouts._configured_active_checkout_limit(
                    {checkouts.ACTIVE_CHECKOUT_LIMIT_ENV: raw}
                )

    def test_parent_directory_is_not_a_checkout_process_scope(self) -> None:
        parent = self.root
        self.assertFalse(
            checkouts._path_inside_any(parent, [self.checkout, self.repo])
        )
        self.assertTrue(
            checkouts._path_inside_any(self.checkout, [self.checkout, self.repo])
        )
        self.assertTrue(
            checkouts._path_inside_any(self.checkout / "nested", [self.checkout])
        )

    def test_task_in_parent_directory_does_not_block_child_checkout(self) -> None:
        with checkouts.tasks._database() as connection:
            connection.execute(
                """
                INSERT INTO tasks(
                    task_id, host, unit, attempt, state, resume_policy,
                    argv_json, argv_sha256, cwd, runtime_seconds,
                    cpu_weight, io_weight, memory_max_bytes,
                    created_at_unix, updated_at_unix, launcher_json,
                    last_observation_json, resource_keys_json, lease_owner_id
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "c" * 24,
                    "local",
                    "grabowski-task-" + "c" * 24 + "-a1.service",
                    1,
                    "running",
                    "manual",
                    '["/bin/true"]',
                    "d" * 64,
                    str(self.root),
                    60,
                    100,
                    100,
                    None,
                    int(time.time()),
                    int(time.time()),
                    "{}",
                    None,
                    "[]",
                    "task:" + "c" * 24,
                ),
            )
            connection.commit()
        self.assertEqual(
            checkouts._task_records([self.checkout, self.repo]),
            [],
        )

    def test_task_inventory_schema_drift_is_unobservable(self) -> None:
        self.task_db.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.task_db) as connection:
            connection.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY)")
            connection.commit()

        with self.assertRaisesRegex(
            RuntimeError, "Task inventory projection is unavailable"
        ):
            checkouts._task_records([self.checkout, self.repo])

        assessment = work_admission.assess_repository_admission(
            repo=str(self.repo),
            owner_id="owner-a",
            operation="broad_repository_lease",
            inventory_loader=lambda repo: checkouts.checkout_inventory(
                repo,
                include_processes=False,
                include_tasks=True,
                include_resources=False,
            ),
            reconciliation_loader=lambda _repo: {
                "bindings": [],
                "pagination": {"has_more": False},
                "source_snapshot": {"repository_errors": []},
                "snapshot_sha256": "a" * 64,
            },
        )
        self.assertEqual(assessment["decision"], "blocked")
        self.assertIn("inventory-unobservable", assessment["blocker_codes"])
        self.assertTrue(
            any(
                "Task inventory projection is unavailable"
                in str(blocker.get("detail", ""))
                for blocker in assessment["blockers"]
            )
        )

    def test_process_cgroup_reports_exact_systemd_task_unit(self) -> None:
        proc_entry = self.root / "proc" / "43210"
        proc_entry.mkdir(parents=True)
        unit = "grabowski-task-" + "a" * 24 + "-a2.service"
        (proc_entry / "cgroup").write_text(
            f"0::/user.slice/app.slice/{unit}\n",
            encoding="utf-8",
        )

        self.assertEqual(checkouts._process_systemd_units(proc_entry), [unit])


    def test_archive_ignores_processes_in_main_checkout(self) -> None:
        def fake_processes(paths: list[Path]) -> list[dict[str, object]]:
            if any(path == self.repo for path in paths):
                return [{"pid": 123, "cwd": str(self.repo), "command": "shell"}]
            return []

        with patch.object(checkouts, "_processes_under", side_effect=fake_processes):
            archive = self._archive()

        self.assertEqual(archive["audit"]["coordination_checked"]["processes"], 0)


    def test_archive_ordinary_completed_work_lane_does_not_reread_terminal_source(self) -> None:
        lane_id = "9" * 32
        binding = self._managed_binding(
            source_kind="work_lane",
            source_id=lane_id,
        )
        checkouts._mark_checkout_completed_retained(
            checkout_key=str(binding["checkout_key"]),
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        self._record_terminal_reconciliation(
            binding,
            terminal_state="pr_opened",
            lease_release_ready=True,
        )
        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                side_effect=RuntimeError("historical lane unavailable"),
            ) as source_evidence,
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
            ) as archive_authority,
        ):
            result = checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "ordinary terminal lane remains archivable",
                int(time.time()) + 3600,
                self.head,
                "topic",
            )
        source_evidence.assert_not_called()
        archive_authority.assert_not_called()
        self.assertEqual("archived", result["lifecycle_binding"]["phase"])
        self.assertIsNone(result["audit"]["blocked_followup_archive_evidence"])

    def test_archive_blocks_nonterminal_followup_after_capacity_release(self) -> None:
        lane_id = "a" * 32
        binding = self._managed_binding(
            source_kind="work_lane",
            source_id=lane_id,
        )
        checkouts._mark_checkout_completed_retained(
            checkout_key=str(binding["checkout_key"]),
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        self._record_terminal_reconciliation(
            binding,
            terminal_state="blocked_with_durable_followup",
            lease_release_ready=False,
        )
        evidence = {
            "terminal_state": "blocked_with_durable_followup",
        }
        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=evidence,
            ),
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
                return_value=None,
            ) as archive_gate,
            self.assertRaisesRegex(
                RuntimeError,
                "capacity release does not authorize checkout archive",
            ),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "must stay retained while followup is open",
                int(time.time()) + 3600,
                self.head,
                "topic",
            )
        archive_gate.assert_called_once_with(
            evidence,
            str(binding["checkout_key"]),
            require_terminal_task=True,
        )
        current = checkouts._lifecycle_bindings([str(binding["checkout_key"])])[
            str(binding["checkout_key"])
        ]
        self.assertEqual("completed_retained", current["phase"])
        self.assertEqual({}, checkouts._latest_archives([str(binding["checkout_key"])]))

    def test_archive_allows_capacity_released_lane_after_followup_is_terminal(self) -> None:
        lane_id = "b" * 32
        binding = self._managed_binding(
            source_kind="work_lane",
            source_id=lane_id,
        )
        checkouts._mark_checkout_completed_retained(
            checkout_key=str(binding["checkout_key"]),
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        self._record_terminal_reconciliation(
            binding,
            terminal_state="blocked_with_durable_followup",
            lease_release_ready=False,
        )
        evidence = {
            "terminal_state": "blocked_with_durable_followup",
        }
        followup_authority = {
            "kind": "work_lane_blocked_followup_authority",
            "authority_sha256": "a" * 64,
        }
        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=evidence,
            ),
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
                return_value=followup_authority,
            ) as archive_gate,
        ):
            result = checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "followup is terminal",
                int(time.time()) + 3600,
                self.head,
                "topic",
            )
        self.assertEqual(3, archive_gate.call_count)
        for call in archive_gate.call_args_list:
            self.assertEqual(
                call.args,
                (evidence, str(binding["checkout_key"])),
            )
            self.assertEqual(call.kwargs, {"require_terminal_task": True})
        self.assertEqual("archived", result["lifecycle_binding"]["phase"])
        archive_evidence = result["audit"]["blocked_followup_archive_evidence"]
        self.assertEqual(evidence, archive_evidence["source_evidence"])
        self.assertEqual(
            followup_authority,
            archive_evidence["followup_authority"],
        )
        self.assertEqual(
            checkouts._sha256_json(
                {
                    "source_evidence": evidence,
                    "followup_authority": followup_authority,
                }
            ),
            archive_evidence["authority_sha256"],
        )

    def test_archive_revalidates_followup_authority_after_resource_acquisition(self) -> None:
        lane_id = "c" * 32
        binding = self._managed_binding(
            source_kind="work_lane",
            source_id=lane_id,
        )
        checkout_key = str(binding["checkout_key"])
        checkouts._mark_checkout_completed_retained(
            checkout_key=checkout_key,
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        self._record_terminal_reconciliation(
            binding,
            terminal_state="blocked_with_durable_followup",
            lease_release_ready=False,
        )
        evidence = {
            "terminal_state": "blocked_with_durable_followup",
        }
        followup_authority = {
            "kind": "work_lane_blocked_followup_authority",
            "authority_sha256": "a" * 64,
        }
        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=evidence,
            ),
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
                side_effect=[followup_authority, None],
            ) as archive_gate,
            self.assertRaisesRegex(
                RuntimeError,
                "capacity release does not authorize checkout archive",
            ),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "followup changed after lease acquisition",
                int(time.time()) + 3600,
                self.head,
                "topic",
            )
        self.assertEqual(2, archive_gate.call_count)
        current = checkouts._lifecycle_bindings([checkout_key])[checkout_key]
        self.assertEqual("completed_retained", current["phase"])
        self.assertEqual({}, checkouts._latest_archives([checkout_key]))

    def test_archive_rejects_followup_evidence_drift_after_resource_acquisition(self) -> None:
        lane_id = "d" * 32
        binding = self._managed_binding(
            source_kind="work_lane",
            source_id=lane_id,
        )
        checkout_key = str(binding["checkout_key"])
        checkouts._mark_checkout_completed_retained(
            checkout_key=checkout_key,
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        self._record_terminal_reconciliation(
            binding,
            terminal_state="blocked_with_durable_followup",
            lease_release_ready=False,
        )
        evidence = {
            "terminal_state": "blocked_with_durable_followup",
            "evidence_sha256": "e" * 64,
        }
        authority_before = {
            "kind": "work_lane_blocked_followup_authority",
            "durable_followup_binding": {
                "task_revision": 3,
                "task_spec_sha256": "a" * 64,
                "task_state": "verified",
            },
            "authority_sha256": "1" * 64,
        }
        authority_after = {
            "kind": "work_lane_blocked_followup_authority",
            "durable_followup_binding": {
                "task_revision": 4,
                "task_spec_sha256": "b" * 64,
                "task_state": "verified",
            },
            "authority_sha256": "2" * 64,
        }
        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=evidence,
            ) as source_evidence,
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
                side_effect=[authority_before, authority_after],
            ) as archive_authority,
            self.assertRaisesRegex(
                RuntimeError,
                "archive authority changed during archive preflight",
            ),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "followup authority changed after lease acquisition",
                int(time.time()) + 3600,
                self.head,
                "topic",
            )
        self.assertEqual(2, source_evidence.call_count)
        self.assertEqual(2, archive_authority.call_count)
        current = checkouts._lifecycle_bindings([checkout_key])[checkout_key]
        self.assertEqual("completed_retained", current["phase"])
        self.assertEqual({}, checkouts._latest_archives([checkout_key]))

    def test_archive_revalidates_followup_authority_at_commit_boundary(self) -> None:
        lane_id = "e" * 32
        binding = self._managed_binding(
            source_kind="work_lane",
            source_id=lane_id,
        )
        checkout_key = str(binding["checkout_key"])
        checkouts._mark_checkout_completed_retained(
            checkout_key=checkout_key,
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        self._record_terminal_reconciliation(
            binding,
            terminal_state="blocked_with_durable_followup",
            lease_release_ready=False,
        )
        evidence = {
            "terminal_state": "blocked_with_durable_followup",
            "evidence_sha256": "e" * 64,
        }
        authority_before = {
            "kind": "work_lane_blocked_followup_authority",
            "durable_followup_binding": {
                "task_revision": 3,
                "task_spec_sha256": "a" * 64,
                "task_state": "verified",
            },
            "authority_sha256": "1" * 64,
        }
        authority_at_commit = {
            "kind": "work_lane_blocked_followup_authority",
            "durable_followup_binding": {
                "task_revision": 4,
                "task_spec_sha256": "b" * 64,
                "task_state": "verified",
            },
            "authority_sha256": "2" * 64,
        }
        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=evidence,
            ),
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
                side_effect=[
                    authority_before,
                    authority_before,
                    authority_at_commit,
                ],
            ) as archive_authority,
            self.assertRaisesRegex(
                RuntimeError,
                "archive authority changed at archive commit boundary",
            ),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "followup changes during archive materialization",
                int(time.time()) + 3600,
                self.head,
                "topic",
            )

        self.assertEqual(3, archive_authority.call_count)
        current = checkouts._lifecycle_bindings([checkout_key])[checkout_key]
        self.assertEqual("completed_retained", current["phase"])
        self.assertEqual({}, checkouts._latest_archives([checkout_key]))
        self.assertEqual(
            1,
            len(checkouts._active_checkout_operation_uncertainties()),
        )

    def test_archive_converges_managed_binding_to_terminal_identity(self) -> None:
        self._managed_binding()
        (self.checkout / "README.md").write_text("terminal head\n", encoding="utf-8")
        self._git("add", "README.md", cwd=self.checkout)
        self._git("commit", "-m", "terminal head", cwd=self.checkout)
        terminal_head = self._git(
            "rev-parse", "HEAD", cwd=self.checkout
        ).stdout.strip()

        result = checkouts.grabowski_checkout_archive(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            "archive exact terminal identity",
            int(time.time()) + 3600,
            terminal_head,
            "topic",
        )

        binding = result["lifecycle_binding"]
        self.assertEqual(binding["phase"], "archived")
        self.assertEqual(binding["expected_head"], terminal_head)
        self.assertEqual(binding["expected_branch"], "topic")
        self.assertIsNotNone(binding["terminal_at_unix"])
        inventory = checkouts.checkout_inventory(
            str(self.repo),
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        record = next(
            item for item in inventory["worktrees"]
            if item["path"] == str(self.checkout.resolve())
        )
        self.assertTrue(record["lifecycle_decision"]["binding_consistent"])
        self.assertEqual(record["lifecycle_decision"]["binding_drift_reasons"], [])

    def _terminal_source_evidence(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "kind": "bureau_task",
            "source_id": "GRABOWSKI-OPERATOR-SURFACE-V1-T095",
            "terminal_state": "verified",
            "evidence_sha256": "a" * 64,
        }

    def _detached_merged_topic(self, *, publish_remote: bool = True) -> tuple[str, str]:
        (self.checkout / "README.md").write_text("topic terminal head\n", encoding="utf-8")
        self._git("add", "README.md", cwd=self.checkout)
        self._git("commit", "-m", "topic terminal head", cwd=self.checkout)
        topic_head = self._git("rev-parse", "HEAD", cwd=self.checkout).stdout.strip()
        self._git("merge", "--no-ff", "topic", "-m", "merge topic", cwd=self.repo)
        merge_head = self._git("rev-parse", "HEAD", cwd=self.repo).stdout.strip()
        if publish_remote:
            self._publish_remote()
        self._git("checkout", "--detach", merge_head, cwd=self.checkout)
        return topic_head, merge_head

    def test_partial_terminal_detached_archive_reconciles_bound_transition(self) -> None:
        binding = self._managed_binding()
        topic_head, merge_head = self._detached_merged_topic()
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )

        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=self._terminal_source_evidence(),
            ),
            patch.object(
                checkouts,
                "_mark_checkout_archived_in_connection",
                side_effect=RuntimeError("simulated detached lifecycle failure"),
            ),
            self.assertRaisesRegex(RuntimeError, "simulated detached lifecycle failure"),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "partial terminal detached archive",
                int(time.time()) + 3600,
                merge_head,
                None,
                expected_physical_identity=expected_identity,
            )

        fence = checkouts._active_checkout_operation_uncertainties()[0]
        transition = fence["evidence"].get("terminal_detached_transition")
        self.assertIsInstance(transition, dict)
        self.assertEqual(transition["expected_head"], binding["expected_head"])
        self.assertEqual(transition["expected_branch"], "topic")
        self.assertEqual(transition["branch_head"], topic_head)
        self.assertEqual(transition["detached_head"], merge_head)

        manifest_path = checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["terminal_detached_transition"], transition)

        unbound_evidence = dict(fence["evidence"])
        unbound_evidence.pop("terminal_detached_transition")
        self.assertEqual(
            checkouts._partial_archive_manifest(unbound_evidence)["state"],
            "invalid",
        )

        self._expire_uncertainty_lease(fence)
        readback = checkouts._archive_uncertainty_readback(fence)
        self.assertEqual(readback["state"], "recoverable_complete")

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "reconciled")
        self.assertEqual(reconciliation["outcome"], "reconciled_success")
        lifecycle = checkouts._strict_lifecycle_binding(fence["checkout_key"])
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["phase"], "archived")
        self.assertEqual(lifecycle["expected_head"], merge_head)
        self.assertIsNone(lifecycle["expected_branch"])

    def test_partial_terminal_detached_archive_branch_drift_stays_fenced(self) -> None:
        self._managed_binding()
        _topic_head, merge_head = self._detached_merged_topic()
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )

        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=self._terminal_source_evidence(),
            ),
            patch.object(
                checkouts,
                "_mark_checkout_archived_in_connection",
                side_effect=RuntimeError("simulated detached lifecycle failure"),
            ),
            self.assertRaisesRegex(RuntimeError, "simulated detached lifecycle failure"),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "partial detached branch drift",
                int(time.time()) + 3600,
                merge_head,
                None,
                expected_physical_identity=expected_identity,
            )

        fence = checkouts._active_checkout_operation_uncertainties()[0]
        self._expire_uncertainty_lease(fence)
        moved = self._git("commit", "--allow-empty", "-m", "move detached source branch").stdout
        moved = self._git("rev-parse", "HEAD").stdout.strip()
        self._git("update-ref", "refs/heads/topic", moved)

        readback = checkouts._archive_uncertainty_readback(fence)

        self.assertEqual(readback["state"], "still_fenced")
        self.assertEqual(readback["partial_state"], "contradictory")
        self.assertEqual(
            readback["partial_reason"],
            "archive-terminal-detached-branch-drift",
        )

    def test_archive_allows_terminal_remote_secured_detached_merge_descendant(self) -> None:
        self._managed_binding()
        topic_head, merge_head = self._detached_merged_topic()

        with patch(
            "grabowski_checkout_terminal_sources.source_terminal_evidence",
            return_value=self._terminal_source_evidence(),
        ):
            result = checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "archive terminal detached merge",
                int(time.time()) + 3600,
                merge_head,
                None,
            )

        transition = result["terminal_detached_transition"]
        self.assertEqual(transition["expected_head"], self.head)
        self.assertEqual(transition["expected_branch"], "topic")
        self.assertEqual(transition["branch_head"], topic_head)
        self.assertEqual(transition["detached_head"], merge_head)
        self.assertTrue(transition["current_remote_secured_refs"])
        self.assertTrue(transition["branch_remote_secured_refs"])
        lease_keys = {item["resource_key"] for item in result["lease"]["leases"]}
        self.assertIn(f"repo:{self.repo.resolve()}:branch:topic", lease_keys)
        self.assertEqual(result["manifest"]["terminal_detached_transition"], transition)
        self.assertEqual(result["audit"]["terminal_detached_transition"], transition)
        self.assertEqual(result["lifecycle_binding"]["phase"], "archived")
        self.assertEqual(result["lifecycle_binding"]["expected_head"], merge_head)
        self.assertIsNone(result["lifecycle_binding"]["expected_branch"])

    def test_terminal_detached_archive_rolls_back_retention_with_lifecycle_failure(self) -> None:
        binding = self._managed_binding()
        checkout_key = str(binding["checkout_key"])
        retention_before = checkouts._retention_records([checkout_key])[checkout_key]
        _, merge_head = self._detached_merged_topic()

        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=self._terminal_source_evidence(),
            ),
            patch.object(
                checkouts,
                "_mark_checkout_archived_in_connection",
                side_effect=RuntimeError("simulated detached lifecycle failure"),
            ),
            self.assertRaisesRegex(RuntimeError, "simulated detached lifecycle failure"),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "rollback detached archive identity",
                int(time.time()) + 3600,
                merge_head,
                None,
            )

        retention_after = checkouts._retention_records([checkout_key])[checkout_key]
        self.assertEqual(retention_after, retention_before)
        lifecycle = checkouts._lifecycle_bindings([checkout_key])[checkout_key]
        self.assertEqual(lifecycle["phase"], "active")
        self.assertEqual(lifecycle["expected_head"], self.head)
        self.assertEqual(lifecycle["expected_branch"], "topic")
        self.assertIsNone(checkouts._latest_archive_for_key(checkout_key))

    def test_archive_rejects_detached_checkout_when_source_is_not_terminal(self) -> None:
        self._managed_binding()
        _, merge_head = self._detached_merged_topic()

        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                side_effect=RuntimeError("source is not terminal"),
            ),
            self.assertRaisesRegex(RuntimeError, "source is not terminal"),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "reject nonterminal detached merge",
                int(time.time()) + 3600,
                merge_head,
                None,
            )

        with checkouts._database() as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM archives").fetchone()[0], 0)

    def test_archive_rejects_detached_head_outside_lifecycle_branch_genealogy(self) -> None:
        self._managed_binding()
        (self.checkout / "README.md").write_text("topic head\n", encoding="utf-8")
        self._git("add", "README.md", cwd=self.checkout)
        self._git("commit", "-m", "topic head", cwd=self.checkout)
        (self.repo / "main-only.txt").write_text("main only\n", encoding="utf-8")
        self._git("add", "main-only.txt", cwd=self.repo)
        self._git("commit", "-m", "main only", cwd=self.repo)
        main_head = self._git("rev-parse", "HEAD", cwd=self.repo).stdout.strip()
        self._publish_remote()
        self._git("checkout", "--detach", main_head, cwd=self.checkout)

        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=self._terminal_source_evidence(),
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "Detached checkout head does not descend from the lifecycle branch head",
            ),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "reject divergent detached head",
                int(time.time()) + 3600,
                main_head,
                None,
            )

    def test_archive_rejects_terminal_detached_head_without_remote_security(self) -> None:
        self._managed_binding()
        _, merge_head = self._detached_merged_topic(publish_remote=False)

        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=self._terminal_source_evidence(),
            ),
            self.assertRaisesRegex(RuntimeError, "Detached checkout head is not remotely secured"),
        ):
            checkouts.grabowski_checkout_archive(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                "reject unsecured detached head",
                int(time.time()) + 3600,
                merge_head,
                None,
            )

    def test_archive_rejects_managed_binding_branch_drift_before_effects(self) -> None:
        binding = self._managed_binding()
        checkout_key = str(binding["checkout_key"])
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET expected_branch=? WHERE checkout_key=?",
                ("other", checkout_key),
            )
            connection.commit()
        retention_before = checkouts._retention_records([checkout_key])[checkout_key]

        with self.assertRaisesRegex(
            RuntimeError, "lifecycle branch changed before archive"
        ):
            self._archive()

        retention_after = checkouts._retention_records([checkout_key])[checkout_key]
        self.assertEqual(retention_after, retention_before)
        with checkouts._database() as connection:
            count = connection.execute("SELECT count(*) FROM archives").fetchone()[0]
        self.assertEqual(count, 0)

    def test_archive_uses_exact_checkout_common_dir_and_branch_operation_leases(self) -> None:
        result = self._archive()
        keys = {item["resource_key"] for item in result["lease"]["leases"]}
        self.assertEqual(
            keys,
            {
                f"path:{self.checkout.resolve()}",
                f"path:{self._common_dir()}",
                f"repo:{self.repo.resolve()}:branch:topic",
            },
        )
        self.assertNotIn(f"repo:{self.repo.resolve()}", keys)

    def _bureau_resource_partition(self, keys):
        return sorted(
            key
            for key in keys
            if key in {
                f"path:{self.checkout.resolve()}",
                f"path:{self._common_dir()}",
            }
        )

    def _bureau_contract_for_test(self, keys, **kwargs):
        return {"phase": "work"} if self._bureau_resource_partition(keys) else None

    def test_bureau_checkout_cleanup_sequences_resource_classes_and_succeeds(self) -> None:
        with (
            patch.object(
                checkouts.resources.bureau_leases,
                "bureau_resource_keys",
                side_effect=self._bureau_resource_partition,
            ),
            patch.object(
                checkouts.resources.bureau_leases,
                "enforce_bureau_lease_contract",
                side_effect=self._bureau_contract_for_test,
            ),
        ):
            archived = self._archive()
            classes = archived["lease"]["resource_classes"]
            self.assertEqual(
                set(classes["bureau"]),
                {
                    f"path:{self.checkout.resolve()}",
                    f"path:{self._common_dir()}",
                },
            )
            self.assertEqual(
                classes["non_bureau"],
                [f"repo:{self.repo.resolve()}:branch:topic"],
            )
            archive = archived["archive"]
            dry_run = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=self.head,
                expected_branch="topic",
            )
            applied = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=False,
                plan_id=dry_run["dry_run_record"]["plan_id"],
                expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                confirmation="remove-linked-checkout",
            )
        self.assertFalse(self.checkout.exists())
        self.assertNotIn("--force", applied["result"]["argv"])
        self.assertEqual(checkouts._read_resource_leases(), [])

    def test_resource_lease_reader_fails_before_query_when_contract_is_invalid(self) -> None:
        lease_queries: list[str] = []

        class Connection:
            def execute(self, query, _parameters):
                lease_queries.append(query)
                raise AssertionError("lease rows must not be read without a valid contract")

            def close(self):
                pass

        with (
            patch.object(checkouts, "_readonly_connection", return_value=Connection()),
            patch.object(
                checkouts.resources,
                "_begin_resource_lease_projection_read",
                side_effect=RuntimeError("Resource lease contract metadata is missing"),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "contract metadata is missing"):
                checkouts._read_resource_leases()

        self.assertEqual(lease_queries, [])

    def test_resource_lease_reader_does_not_hide_sqlite_failure(self) -> None:
        class Connection:
            def execute(self, query, _parameters=()):
                if query.startswith("SELECT * FROM leases"):
                    raise sqlite3.OperationalError("database is locked")
                raise AssertionError(f"unexpected query: {query}")

            def close(self):
                pass

        with (
            patch.object(checkouts, "_readonly_connection", return_value=Connection()),
            patch.object(
                checkouts.resources,
                "_begin_resource_lease_projection_read",
                return_value="1",
            ),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "Resource lease projection is unavailable"
            ):
                checkouts._read_resource_leases()

    def test_resource_lease_reader_accepts_future_aggregate_schema_with_contract_v1(self) -> None:
        checkouts.resources.acquire_resources(
            "future-schema-owner",
            [f"path:{self.checkout.resolve()}"],
            purpose="future aggregate schema lease projection proof",
            ttl_seconds=3600,
        )
        with sqlite3.connect(self.resource_db) as connection:
            connection.execute(
                "UPDATE metadata SET value='4' WHERE key='schema_version'"
            )
            connection.commit()

        leases = checkouts._read_resource_leases()

        self.assertEqual(1, len(leases))
        self.assertEqual("future-schema-owner", leases[0]["owner_id"])
        self.assertEqual(f"path:{self.checkout.resolve()}", leases[0]["resource_key"])

    def test_mixed_bureau_and_non_bureau_acquire_remains_forbidden(self) -> None:
        bureau_key = f"path:{self.checkout.resolve()}"
        branch_key = f"repo:{self.repo.resolve()}:branch:topic"

        def classify(keys):
            return [bureau_key] if bureau_key in keys else []

        def contract(keys, **kwargs):
            return {"phase": "work"} if classify(keys) else None

        with (
            patch.object(
                checkouts.resources.bureau_leases,
                "bureau_resource_keys",
                side_effect=classify,
            ),
            patch.object(
                checkouts.resources.bureau_leases,
                "enforce_bureau_lease_contract",
                side_effect=contract,
            ),
        ):
            with self.assertRaisesRegex(
                ValueError, "Bureau and non-Bureau resources must be acquired separately"
            ):
                checkouts.resources.acquire_resources(
                    "mixed-owner",
                    [bureau_key, branch_key],
                    purpose="forbidden mixed checkout acquire",
                    ttl_seconds=60,
                )

    def test_checkout_resource_sequence_rolls_back_first_group_on_later_failure(self) -> None:
        bureau_keys = [
            f"path:{self.checkout.resolve()}",
            f"path:{self._common_dir()}",
        ]
        branch_key = f"repo:{self.repo.resolve()}:branch:topic"
        calls = []

        def acquire(owner, keys, **kwargs):
            group = list(keys)
            calls.append(group)
            if branch_key in group:
                raise RuntimeError("simulated branch acquire failure")
            return {
                "owner_id": owner,
                "leases": [
                    {"resource_key": key, "owner_id": owner}
                    for key in group
                ],
            }

        with (
            patch.object(
                checkouts.resources.bureau_leases,
                "bureau_resource_keys",
                return_value=bureau_keys,
            ),
            patch.object(checkouts.resources, "acquire_resources", side_effect=acquire),
            patch.object(checkouts.resources, "release_resources") as release,
        ):
            with self.assertRaisesRegex(RuntimeError, "branch acquire failure"):
                checkouts._acquire_checkout_resources(
                    owner_id="owner-a",
                    repo_common_dir=self._common_dir(),
                    checkout_path=self.checkout.resolve(),
                    purpose="rollback sequence test",
                    retention_until_unix=int(time.time()) + 3600,
                    repo_path=self.repo.resolve(),
                    branch="topic",
                    metadata={},
                )
        self.assertEqual(calls, [bureau_keys, [branch_key]])
        release.assert_called_once()
        self.assertEqual(release.call_args.args[1], bureau_keys)

    def test_archive_transaction_rolls_back_on_lifecycle_transition_failure(self) -> None:
        common_dir = self._common_dir()
        binding = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=self.checkout,
            owner_id="owner-a",
            purpose="transaction rollback fixture",
            source_kind="bureau_task",
            source_id="STORAGE-LIFECYCLE-V1-T003",
            artifact_class="operator_worktree",
            retention_until_unix=int(time.time()) + 3600,
            expected_head=self.head,
            expected_branch="topic",
        )
        with patch.object(
            checkouts,
            "_mark_checkout_archived_in_connection",
            side_effect=RuntimeError("simulated lifecycle transition failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated lifecycle"):
                self._archive(aged=False)

        self.assertIsNone(
            checkouts._latest_archive_for_key(binding["checkout_key"])
        )
        stored = checkouts._lifecycle_bindings([binding["checkout_key"]])
        self.assertEqual(stored[binding["checkout_key"]]["phase"], "active")
        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1)
        fence = fences[0]
        self.assertEqual(fence["operation"], "archive")
        leases = checkouts._read_resource_leases()
        self.assertTrue(leases)
        self.assertEqual(
            {item["owner_id"] for item in leases},
            {fence["lease_owner_id"]},
        )

    def test_archive_manifest_failure_retains_uncertainty_fence(self) -> None:
        with patch.object(
            checkouts,
            "_write_json_evidence",
            side_effect=OSError("simulated manifest failure"),
        ):
            with self.assertRaisesRegex(OSError, "simulated manifest failure"):
                self._archive(aged=False)

        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1)
        fence = fences[0]
        self.assertEqual(fence["operation"], "archive")
        leases = checkouts._read_resource_leases()
        self.assertTrue(leases)
        self.assertEqual(
            {item["owner_id"] for item in leases},
            {fence["lease_owner_id"]},
        )

    def test_archive_preserves_committed_state_when_audit_append_fails(self) -> None:
        common_dir = self._common_dir()
        binding = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=self.checkout,
            owner_id="owner-a",
            purpose="audit failure recovery fixture",
            source_kind="bureau_task",
            source_id="STORAGE-LIFECYCLE-V1-T003",
            artifact_class="operator_worktree",
            retention_until_unix=int(time.time()) + 3600,
            expected_head=self.head,
            expected_branch="topic",
        )
        with patch.object(
            checkouts.base,
            "_append_audit",
            side_effect=OSError("simulated audit failure"),
        ):
            with self.assertRaisesRegex(OSError, "simulated audit failure"):
                self._archive(aged=False)

        archive = checkouts._latest_archive_for_key(binding["checkout_key"])
        self.assertIsNotNone(archive)
        assert archive is not None
        self.assertTrue(Path(archive["manifest_path"]).is_file())
        self.assertTrue(all(item["ref"] for item in archive["recovery_refs"]))
        stored = checkouts._lifecycle_bindings([binding["checkout_key"]])
        self.assertEqual(stored[binding["checkout_key"]]["phase"], "archived")
        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1)
        fence = fences[0]
        self.assertEqual(fence["operation"], "archive")
        leases = checkouts._read_resource_leases()
        self.assertTrue(leases)
        self.assertEqual(
            {item["owner_id"] for item in leases},
            {fence["lease_owner_id"]},
        )
        with checkouts.resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=? WHERE owner_id=?",
                (int(time.time()) - 1, fence["lease_owner_id"]),
            )
            connection.commit()
        reconciled = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(reconciled["state"], "reconciled")
        self.assertEqual(reconciled["outcome"], "confirmed_success")
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])
        self.assertEqual(checkouts._read_resource_leases(), [])

    def test_disjoint_source_file_lease_does_not_block_archive(self) -> None:
        checkouts.resources.acquire_resources(
            "foreign-source-owner",
            [f"path:{self.repo / 'README.md'}"],
            purpose="edit disjoint source file",
            ttl_seconds=3600,
        )
        result = self._archive()
        self.assertEqual(
            result["audit"]["coordination_checked"]["resource_leases"], 0
        )

    def test_relevant_same_owner_lease_still_blocks_archive(self) -> None:
        checkouts.resources.acquire_resources(
            "owner-a",
            [f"path:{self.checkout.resolve()}"],
            purpose="active work still owns checkout path",
            ttl_seconds=3600,
        )
        with self.assertRaisesRegex(RuntimeError, "resources=1"):
            self._archive()

    def test_common_dir_lease_serializes_archive(self) -> None:
        checkouts.resources.acquire_resources(
            "foreign-git-owner",
            [f"path:{self._common_dir()}"],
            purpose="mutate shared Git metadata",
            ttl_seconds=3600,
        )
        with self.assertRaisesRegex(RuntimeError, "resources=1"):
            self._archive()

    def test_persisted_emergency_recovery_broad_repo_lease_still_blocks_archive(self) -> None:
        resource_key = f"repo:{self.repo}"
        scope = {
            "schema_version": 1,
            "repository": str(self.repo),
            "task_id": "CHECKOUT-EMERGENCY-RECOVERY",
            "base_head": self.head,
            "head": self.head,
            "branch": "topic",
            "worktree": str(self.checkout),
            "effects": ["write"],
            "paths": [str(self.repo / "README.md")],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        checkouts.resources.acquire_resources(
            "foreign-broad-owner",
            [resource_key],
            purpose="validated recovery placeholder",
            ttl_seconds=3600,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
            admission_assessor=lambda **kwargs: {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "read_only": True,
            },
        )
        with sqlite3.connect(self.resource_db) as connection:
            stored = json.loads(
                connection.execute(
                    "SELECT metadata_json FROM leases WHERE resource_key=?",
                    (resource_key,),
                ).fetchone()[0]
            )
            stored["lease_mode"] = "emergency-recovery"
            metadata_json, metadata_sha256 = checkouts.resources._metadata(stored)
            connection.execute(
                "UPDATE leases SET metadata_json=?, metadata_sha256=? "
                "WHERE resource_key=?",
                (metadata_json, metadata_sha256, resource_key),
            )
        with self.assertRaisesRegex(RuntimeError, "resources=1"):
            self._archive()

    def test_archive_ignores_repo_cwd_task_without_related_resources(self) -> None:
        self._insert_running_task(marker="g", cwd=self.repo, resource_keys=[])

        archived = self._archive()
        self.assertEqual(
            archived["audit"]["coordination_checked"]["tasks"],
            0,
        )

    def test_archive_preserves_checkout_cwd_task_blocker(self) -> None:
        self._insert_running_task(marker="h", cwd=self.checkout, resource_keys=[])

        with self.assertRaisesRegex(RuntimeError, "tasks=1"):
            self._archive()

    def test_archive_ignores_disjoint_source_path_task_resource(self) -> None:
        self._insert_running_task(
            marker="i",
            cwd=self.repo,
            resource_keys=[f"path:{self.repo / 'src' / 'unrelated.py'}"],
        )

        archived = self._archive()
        self.assertEqual(
            archived["audit"]["coordination_checked"]["tasks"],
            0,
        )

    def test_archive_preserves_same_branch_scoped_task_blocker(self) -> None:
        self._insert_running_task(
            marker="j",
            cwd=self.repo,
            resource_keys=[f"repo:{self.repo}:branch:topic"],
        )

        with self.assertRaisesRegex(RuntimeError, "tasks=1"):
            self._archive()

    def test_archive_ignores_other_branch_scoped_task(self) -> None:
        self._insert_running_task(
            marker="k",
            cwd=self.repo,
            resource_keys=[f"repo:{self.repo}:branch:other"],
        )

        archived = self._archive()
        self.assertEqual(
            archived["audit"]["coordination_checked"]["tasks"],
            0,
        )

    def test_archive_preserves_repo_scoped_task_blocker(self) -> None:
        self._insert_running_task(
            marker="e",
            cwd=self.repo,
            resource_keys=[f"repo:{self.repo}"],
        )

        with self.assertRaisesRegex(RuntimeError, "tasks=1"):
            self._archive()

    def test_inventory_is_deterministic_and_shows_linked_checkout(self) -> None:
        first = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        second = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        self.assertEqual(first["inventory_sha256"], second["inventory_sha256"])
        self.assertTrue(
            work_admission._complete_repository_inventory(
                first,
                repository=str(self.repo.resolve()),
                worktrees=first["worktrees"],
            )
        )
        paths = [item["path"] for item in first["worktrees"]]
        self.assertEqual(paths, sorted(paths))
        linked = next(item for item in first["worktrees"] if item["path"] == str(self.checkout))
        self.assertTrue(linked["is_linked"])
        self.assertEqual(linked["head"], self.head)
        self.assertEqual(linked["branch"], "topic")
        self.assertFalse(linked["status"]["dirty"])
        self.assertEqual(linked["lifecycle_state"], "unclassified_clean")
        self.assertEqual(linked["hygiene_mark"], "unknown")
        self.assertFalse(linked["cleanup_candidate"])
        self.assertFalse(linked["lifecycle_decision"]["requires_cleanup_dry_run"])
        self.assertIn("permission_to_cleanup", linked["lifecycle_decision"]["does_not_establish"])

    def test_admission_binds_canonical_inventory_for_requested_subdirectory(
        self,
    ) -> None:
        requested_repo = self.repo / "nested" / "source"
        requested_repo.mkdir(parents=True)
        inventory = checkouts.checkout_inventory(
            requested_repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        common_dir = checkouts._git_common_dir(requested_repo)
        self.assertEqual(inventory["repository"], str(self.repo.resolve()))
        self.assertEqual(inventory["requested_repo"], str(requested_repo.resolve()))
        self.assertEqual(inventory["git_common_dir"], str(common_dir))

        target_path = self.root / "worktrees" / "future-target"
        branch = "feat/future-target"
        scope = {
            "schema_version": 1,
            "repository": str(self.repo.resolve()),
            "task_id": "GRABOWSKI-ADMISSION-SUBDIR-TEST",
            "base_head": "0" * 40,
            "head": "a" * 40,
            "branch": branch,
            "worktree": str(target_path),
            "effects": ["write"],
            "paths": [str(self.repo / "README.md")],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        reconciliation = {
            "bindings": [],
            "pagination": {"has_more": False},
            "source_snapshot": {"repository_errors": []},
            "snapshot_sha256": "a" * 64,
        }
        inventory_requests: list[str] = []
        reconciliation_requests: list[str] = []

        def load_inventory(repository: str) -> dict[str, object]:
            inventory_requests.append(repository)
            return inventory

        def load_reconciliation(repository: str) -> dict[str, object]:
            reconciliation_requests.append(repository)
            return reconciliation

        result = work_admission.assess_repository_admission(
            repo=str(requested_repo),
            owner_id="owner-a",
            operation="broad_repository_lease",
            requested_scope=scope,
            inventory_loader=load_inventory,
            reconciliation_loader=load_reconciliation,
        )

        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["scope_mode"], "exact_checkout")
        self.assertEqual(result["repository"], str(self.repo.resolve()))
        self.assertEqual(inventory_requests, [str(requested_repo.resolve())])
        self.assertEqual(reconciliation_requests, [str(self.repo.resolve())])

        def rebound_inventory(**updates: object) -> dict[str, object]:
            body = {
                key: value
                for key, value in inventory.items()
                if key not in {"generated_at_unix", "inventory_sha256"}
            }
            body.update(updates)
            return {
                **body,
                "generated_at_unix": inventory["generated_at_unix"],
                "inventory_sha256": work_admission._digest(body),
            }

        equivalent_common_dir = common_dir / ".." / common_dir.name
        normalized = work_admission.assess_repository_admission(
            repo=str(requested_repo),
            owner_id="owner-a",
            operation="broad_repository_lease",
            requested_scope=scope,
            inventory_loader=lambda _repo: rebound_inventory(
                git_common_dir=str(equivalent_common_dir)
            ),
            reconciliation_loader=lambda _repo: reconciliation,
        )
        self.assertEqual(normalized["decision"], "allow")

        mismatches = {
            "top-level": rebound_inventory(repository=str(self.checkout)),
            "requested-path": rebound_inventory(requested_repo=str(self.repo)),
            "common-dir": rebound_inventory(
                git_common_dir=str(self.checkout / ".git")
            ),
        }
        for label, mismatched_inventory in mismatches.items():
            with self.subTest(label=label):
                blocked = work_admission.assess_repository_admission(
                    repo=str(requested_repo),
                    owner_id="owner-a",
                    operation="broad_repository_lease",
                    requested_scope=scope,
                    inventory_loader=lambda _repo, value=mismatched_inventory: value,
                    reconciliation_loader=lambda _repo: reconciliation,
                )
                self.assertEqual(blocked["decision"], "blocked")
                self.assertIn(
                    "inventory-unobservable", blocked["blocker_codes"]
                )

    def test_archive_creates_recovery_refs_and_preserves_branch(self) -> None:
        result = self._archive()
        archive = result["archive"]
        refs = archive["recovery_refs"]
        self.assertEqual(archive["head"], self.head)
        self.assertEqual(archive["branch"], "topic")
        self.assertEqual(
            self._git("rev-parse", "--verify", "refs/heads/topic").stdout.strip(),
            self.head,
        )
        for item in refs:
            self.assertEqual(
                self._git("rev-parse", "--verify", f"{item['ref']}^{{commit}}").stdout.strip(),
                item["target"],
            )
        manifest = json.loads(Path(archive["manifest_path"]).read_text(encoding="utf-8"))
        self.assertTrue(manifest["rollback"]["branch_preserved"])
        self.assertEqual(manifest["cleanup"]["tool"], "grabowski_checkout_cleanup")

    def test_retain_called_from_linked_checkout_uses_canonical_repo_identity(self) -> None:
        retained_until = int(time.time()) + 3600
        result = checkouts.grabowski_checkout_retain(
            str(self.checkout),
            str(self.checkout),
            "owner-a",
            "retain via linked caller",
            retained_until,
            self.head,
            "topic",
        )
        self.assertEqual(str(self.repo.resolve()), result["retention"]["repo_path"])
        self.assertEqual(str(self.repo.resolve()), result["audit"]["repo"])

    def test_archive_and_cleanup_called_from_linked_checkout_use_canonical_repo_identity(self) -> None:
        retained_until = int(time.time()) + 3600
        archived = checkouts.grabowski_checkout_archive(
            str(self.checkout),
            str(self.checkout),
            "owner-a",
            "archive via linked caller",
            retained_until,
            self.head,
            "topic",
        )
        archive = archived["archive"]
        self.assertEqual(str(self.repo.resolve()), archive["repo_path"])
        self.assertEqual(str(self.repo.resolve()), archived["manifest"]["repo"])
        self.assertEqual(str(self.repo.resolve()), archived["audit"]["repo"])
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.checkout),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=str(archive["archive_id"]),
            expected_head=self.head,
            expected_branch="topic",
        )
        self.assertEqual(str(self.repo.resolve()), dry_run["plan"]["repo"])

    def test_inventory_marks_retained_clean_checkout(self) -> None:
        retained_until = int(time.time()) + 3600
        checkouts.grabowski_checkout_retain(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            "keep for review",
            retained_until,
            self.head,
            "topic",
        )
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        self.assertEqual(linked["lifecycle_state"], "retained")
        self.assertEqual(linked["hygiene_mark"], "retained")
        self.assertTrue(linked["lifecycle_decision"]["retention_active"])
        self.assertFalse(linked["cleanup_candidate"])

    def test_inventory_marks_fresh_archive_as_cleanup_candidate(self) -> None:
        archive_result = self._archive(aged=False)
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        self.assertEqual(linked["lifecycle_state"], "archived_retained")
        self.assertEqual(linked["hygiene_mark"], "archived")
        self.assertFalse(linked["cleanup_candidate"])
        decision = linked["lifecycle_decision"]
        self.assertEqual(decision["archive_grace_seconds"], 0)
        self.assertTrue(decision["archive_grace_elapsed"])
        self.assertFalse(decision["requires_cleanup_dry_run"])
        self.assertEqual(
            linked["lifecycle"]["latest_archive"]["archive_id"],
            archive_result["archive"]["archive_id"],
        )

    def test_cleanup_dry_run_accepts_fresh_archive(self) -> None:
        archive = self._archive(aged=False)["archive"]
        assert isinstance(archive, dict)
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=str(archive["archive_id"]),
            expected_head=self.head,
            expected_branch="topic",
        )
        self.assertFalse(dry_run["plan"]["safe_to_apply"])
        self.assertEqual(dry_run["plan"]["archive_grace_seconds"], 0)
        self.assertTrue(dry_run["plan"]["archive_grace_elapsed"])
        self.assertIn("active_retention_not_elapsed", dry_run["plan"]["cleanup_blockers"])
        self.assertNotIn("archive_grace_not_elapsed", dry_run["plan"]["cleanup_blockers"])

    def test_cleanup_uses_verified_archive_without_github_pull_head_lookup(self) -> None:
        self._git(
            "remote",
            "add",
            "origin",
            "git@github.com:heimgewebe/reposkop.git",
        )
        archive = self._archive()["archive"]
        calls: list[list[str]] = []

        def github_run(argv, **_kwargs):
            calls.append(list(argv))
            if argv[:3] == ["gh", "pr", "list"]:
                self.assertIn("github.com/heimgewebe/reposkop", argv)
                payload = [
                    {
                        "number": 101,
                        "state": "MERGED",
                        "headRefName": "topic",
                        "headRefOid": self.head,
                    }
                ]
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": json.dumps(payload),
                    "stderr": "",
                    "stdout_truncated": False,
                }
            if argv[:2] == ["gh", "api"]:
                self.assertEqual(argv[2:4], ["--hostname", "github.com"])
                self.assertEqual(
                    argv[4],
                    "repos/heimgewebe/reposkop/git/ref/pull/101/head",
                )
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": self.head + "\n",
                    "stderr": "",
                    "stdout_truncated": False,
                }
            raise AssertionError(f"unexpected GitHub command: {argv!r}")

        with patch.object(checkouts.operator, "_run", side_effect=github_run):
            dry_run = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=self.head,
                expected_branch="topic",
            )

        self.assertFalse(dry_run["plan"]["remote_secured"])
        self.assertEqual(dry_run["plan"]["remote_secured_refs"], [])
        self.assertTrue(all(item["present"] for item in dry_run["plan"]["recovery_refs"]))
        self.assertNotIn("head_not_remote_secured", dry_run["plan"]["cleanup_blockers"])
        self.assertTrue(dry_run["plan"]["safe_to_apply"])
        self.assertEqual(len(calls), 0)

    def test_remote_security_prioritizes_exact_head_among_many_reused_branch_prs(self) -> None:
        self._git(
            "remote",
            "add",
            "origin",
            "git@github.com:heimgewebe/reposkop.git",
        )
        _top, _common, records = checkouts._worktree_records(self.repo)
        record = next(item for item in records if item["path"] == str(self.checkout))
        calls: list[list[str]] = []
        payload = [
            {
                "number": number,
                "state": "MERGED",
                "headRefName": "topic",
                "headRefOid": self.head if number == 101 else f"{number % 16:x}" * 40,
            }
            for number in (106, 105, 104, 103, 102, 101)
        ]

        def github_run(argv, **_kwargs):
            calls.append(list(argv))
            if argv[:3] == ["gh", "pr", "list"]:
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": json.dumps(payload),
                    "stderr": "",
                    "stdout_truncated": False,
                }
            if argv[:2] == ["gh", "api"]:
                self.assertIn("/git/ref/pull/101/head", argv[4])
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": self.head + "\n",
                    "stderr": "",
                    "stdout_truncated": False,
                }
            raise AssertionError(f"unexpected GitHub command: {argv!r}")

        with patch.object(checkouts.operator, "_run", side_effect=github_run):
            observed = checkouts._remote_secured_observation(
                record, verify_github_pull_ref=True
            )

        self.assertTrue(observed["remote_secured"])
        self.assertEqual("exact_merged_pull_head", observed["remote_secured_relation"])
        self.assertEqual(2, len(calls))

    def test_remote_security_accepts_ancestor_of_exact_merged_github_pull_head(self) -> None:
        self._git(
            "remote",
            "add",
            "origin",
            "git@github.com:heimgewebe/reposkop.git",
        )
        _top, _common, records = checkouts._worktree_records(self.repo)
        record = next(item for item in records if item["path"] == str(self.checkout))
        merged_head = "1" * 40
        calls: list[list[str]] = []

        def github_run(argv, **_kwargs):
            calls.append(list(argv))
            if argv[:3] == ["gh", "pr", "list"]:
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": json.dumps(
                        [
                            {
                                "number": 101,
                                "state": "MERGED",
                                "headRefName": "topic",
                                "headRefOid": merged_head,
                            }
                        ]
                    ),
                    "stderr": "",
                    "stdout_truncated": False,
                }
            if argv[:2] == ["gh", "api"] and "/git/ref/pull/101/head" in argv[4]:
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": merged_head + "\n",
                    "stderr": "",
                    "stdout_truncated": False,
                }
            if argv[:2] == ["gh", "api"] and "/compare/" in argv[4]:
                self.assertIn(f"compare/{self.head}...{merged_head}", argv[4])
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": json.dumps(
                        {"status": "ahead", "merge_base_sha": self.head}
                    ),
                    "stderr": "",
                    "stdout_truncated": False,
                }
            raise AssertionError(f"unexpected GitHub command: {argv!r}")

        with patch.object(checkouts.operator, "_run", side_effect=github_run):
            observed = checkouts._remote_secured_observation(
                record, verify_github_pull_ref=True
            )

        self.assertTrue(observed["remote_secured"])
        self.assertEqual(
            "ancestor_of_merged_pull_head",
            observed["remote_secured_relation"],
        )
        self.assertEqual(merged_head, observed["remote_secured_head"])
        self.assertEqual(
            ["github:heimgewebe/reposkop:refs/pull/101/head"],
            observed["remote_secured_refs"],
        )
        self.assertEqual(3, len(calls))

    def test_cleanup_accepts_verified_archive_without_matching_github_pull_head_ref(self) -> None:
        self._git(
            "remote",
            "add",
            "origin",
            "https://github.com/heimgewebe/reposkop.git",
        )
        archive = self._archive()["archive"]

        def github_run(argv, **_kwargs):
            if argv[:3] == ["gh", "pr", "list"]:
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": json.dumps(
                        [
                            {
                                "number": 101,
                                "state": "MERGED",
                                "headRefName": "topic",
                                "headRefOid": self.head,
                            }
                        ]
                    ),
                    "stderr": "",
                    "stdout_truncated": False,
                }
            if argv[:2] == ["gh", "api"]:
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "0" * 40 + "\n",
                    "stderr": "",
                    "stdout_truncated": False,
                }
            raise AssertionError(f"unexpected GitHub command: {argv!r}")

        with patch.object(checkouts.operator, "_run", side_effect=github_run):
            dry_run = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=self.head,
                expected_branch="topic",
            )

        self.assertFalse(dry_run["plan"]["remote_secured"])
        self.assertNotIn(
            "head_not_remote_secured",
            dry_run["plan"]["cleanup_blockers"],
        )
        self.assertTrue(dry_run["plan"]["safe_to_apply"])

    def test_cleanup_does_not_depend_on_github_result(self) -> None:
        self._git(
            "remote",
            "add",
            "origin",
            "https://github.com/heimgewebe/reposkop.git",
        )
        archive = self._archive()["archive"]

        with patch.object(
            checkouts.operator,
            "_run",
            return_value={
                "returncode": None,
                "timed_out": False,
                "stdout": "[]",
                "stderr": "",
                "stdout_truncated": False,
            },
        ):
            dry_run = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=self.head,
                expected_branch="topic",
            )

        self.assertFalse(dry_run["plan"]["remote_secured"])
        self.assertNotIn(
            "head_not_remote_secured",
            dry_run["plan"]["cleanup_blockers"],
        )
        self.assertTrue(dry_run["plan"]["safe_to_apply"])

    def test_remote_security_local_ref_fast_path_skips_github(self) -> None:
        self._publish_remote()
        _top, _common, records = checkouts._worktree_records(self.repo)
        record = next(item for item in records if item["path"] == str(self.checkout))
        with patch.object(
            checkouts.operator,
            "_run",
            side_effect=AssertionError("GitHub fallback must not run"),
        ):
            observed = checkouts._remote_secured_observation(
                record,
                verify_github_pull_ref=True,
            )
        self.assertTrue(observed["remote_secured"])
        self.assertIn("refs/remotes/origin/topic", observed["remote_secured_refs"])

    def test_github_remote_identity_parser_fails_closed(self) -> None:
        self.assertEqual(
            checkouts._github_repository_slug_from_remote_url(
                "git@github.com:heimgewebe/reposkop.git"
            ),
            "heimgewebe/reposkop",
        )
        self.assertEqual(
            checkouts._github_repository_slug_from_remote_url(
                "ssh://git@github.com/heimgewebe/reposkop.git"
            ),
            "heimgewebe/reposkop",
        )
        self.assertEqual(
            checkouts._github_repository_slug_from_remote_url(
                "https://github.com/heimgewebe/reposkop.git"
            ),
            "heimgewebe/reposkop",
        )
        rejected = [
            "http://github.com/heimgewebe/reposkop.git",
            "https://user@github.com/heimgewebe/reposkop.git",
            "https://github.com.evil.invalid/heimgewebe/reposkop.git",
            "ssh://root@github.com/heimgewebe/reposkop.git",
            "https://github.com/heimgewebe/reposkop/extra.git",
            "https://github.com/heimgewebe/%72eposkop.git",
        ]
        for remote in rejected:
            with self.subTest(remote=remote):
                self.assertIsNone(
                    checkouts._github_repository_slug_from_remote_url(remote)
                )

    def test_uncertainty_reader_treats_missing_legacy_table_as_empty(self) -> None:
        self.checkout_db.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.checkout_db) as connection:
            connection.execute("CREATE TABLE legacy_only(id INTEGER)")
            connection.commit()

        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_uncertainty_reader_propagates_operational_read_failures(self) -> None:
        class FailingConnection:
            closed = False

            def execute(self, *_args, **_kwargs):
                raise sqlite3.OperationalError("database is locked")

            def close(self):
                self.closed = True

        connection = FailingConnection()
        with patch.object(
            checkouts, "_readonly_connection", return_value=connection
        ):
            with self.assertRaisesRegex(sqlite3.OperationalError, "database is locked"):
                checkouts._active_checkout_operation_uncertainties()
        self.assertTrue(connection.closed)

    def _materialize_uncertainty_fixture(
        self,
        *,
        create_worktree: bool,
        expire_leases: bool = True,
    ) -> tuple[Path, dict[str, object], dict[str, object], str]:
        target = self.root / "worktrees" / "materialized"
        common_dir = checkouts._git_common_dir(self.repo)
        owner = "runtime-deploy-source:materialize-test"
        checkout_key = checkouts._checkout_key(common_dir, target)
        lifecycle = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=target,
            owner_id=owner,
            purpose="materialize uncertainty test",
            source_kind="operator_obligation",
            source_id="goo-runtime-deploy-source-materialize-test",
            artifact_class="deployment-source-worktree",
            retention_until_unix=int(time.time()) + 3600,
            expected_head=self.head,
            expected_branch=None,
        )
        common_dir_key = f"path:{common_dir}"
        path_key = f"path:{target}"
        acquisition = checkouts.resources.acquire_resources(
            owner,
            [path_key, common_dir_key],
            purpose="materialize uncertainty test",
            ttl_seconds=120,
        )
        fence = checkouts._persist_checkout_operation_uncertainty(
            lease={"owner_id": owner, "leases": acquisition["leases"]},
            checkout_key=checkout_key,
            owner_id=owner,
            operation="materialize",
            operation_id="materialize-test",
            evidence={
                "repo": str(self.repo.resolve()),
                "git_common_dir": str(common_dir),
                "checkout_path": str(target),
                "checkout_key": checkout_key,
                "owner_id": owner,
                "expected_head": self.head,
                "expected_branch": None,
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
            },
        )
        if create_worktree:
            self._git("worktree", "add", "--detach", str(target), self.head)
        obligations.open_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "objective": "Materialize the exact detached deployment source.",
                "acceptance": [
                    {
                        "id": "source-materialized",
                        "description": "The exact detached source exists.",
                    }
                ],
                "origin": {
                    "source": "grabowski_runtime_deploy_schedule",
                    "repo": "heimgewebe/grabowski",
                },
            }
        )
        self.assertTrue(
            obligations.status_obligation(
                "goo-runtime-deploy-source-materialize-test"
            )["continuation_required"]
        )
        with self.assertRaisesRegex(RuntimeError, "durably fenced"):
            checkouts._require_no_checkout_operation_uncertainty([common_dir_key])
        if expire_leases:
            self._expire_uncertainty_lease(fence)
        return target, fence, lifecycle, common_dir_key

    def test_materialize_uncertainty_reconcile_removes_exact_created_worktree(self) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=True)
        )
        self.assertTrue(target.exists())
        self.assertEqual(
            checkouts._materialize_uncertainty_readback(fence)["state"],
            "recoverable_created",
        )
        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "reconciled_success")
        self.assertFalse(target.exists())
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])
        obligation_status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertFalse(obligation_status["continuation_required"])
        self.assertEqual(obligation_status["resolution_disposition"], "resolved")

    def test_materialize_uncertainty_reconcile_respects_git_mutation_freeze(self) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=True)
        )
        mutation_gate = checkouts.operator._require_operator_mutation
        mutation_gate.reset_mock()

        def reject_git_mutation(capability: str, **_kwargs) -> None:
            if capability == "git_cli":
                raise PermissionError("git mutation frozen")

        mutation_gate.side_effect = reject_git_mutation
        try:
            with self.assertRaisesRegex(PermissionError, "git mutation frozen"):
                checkouts.grabowski_checkout_uncertainty_reconcile(
                    fence["fence_id"],
                    "reconcile-checkout-operation-outcome",
                )
        finally:
            mutation_gate.side_effect = None

        self.assertEqual(
            [item.args[0] for item in mutation_gate.call_args_list],
            ["resource_lease", "git_cli"],
        )
        git_gate = mutation_gate.call_args_list[1]
        self.assertEqual(git_gate.kwargs["path"], str(target))
        self.assertEqual(git_gate.kwargs["repo"], str(self.repo.resolve()))
        self.assertTrue(target.exists())
        self.assertIsNotNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(
            [item["fence_id"] for item in checkouts._active_checkout_operation_uncertainties()],
            [fence["fence_id"]],
        )

    def _materialize_uncertainty_retention(
        self,
        target: Path,
        lifecycle: dict[str, object],
    ) -> dict[str, object]:
        return checkouts._upsert_retention(
            checkout_key=str(lifecycle["checkout_key"]),
            repo_common_dir=checkouts._git_common_dir(self.repo),
            repo_path=self.repo,
            checkout_path=target,
            owner_id=str(lifecycle["owner_id"]),
            purpose=f"detached runtime deploy source {self.head[:12]}",
            retention_until_unix=int(lifecycle["retention_until_unix"]),
            expected_head=self.head,
            expected_branch=None,
        )

    def test_materialize_uncertainty_reconcile_preserves_completed_source(self) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=True)
        )
        retention = self._materialize_uncertainty_retention(target, lifecycle)
        obligations.close_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "outcome": "completed",
                "evidence": [
                    {
                        "acceptance_id": "source-materialized",
                        "status": "passed",
                        "source": "receipt",
                        "reference": (
                            f"runtime-deploy-source-materialized:{self.head}:"
                            "materialize-test"
                        ),
                        "sha256": "8" * 64,
                    }
                ],
                "closure_classification": {
                    "convergence_required": False,
                    "reason": "process_only",
                },
            }
        )
        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_success")
        self.assertTrue(target.exists())
        self.assertIsNotNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {str(lifecycle["checkout_key"]): retention},
        )
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])
        obligation_status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(obligation_status["state"], "completed")
        self.assertFalse(obligation_status["continuation_required"])


    def test_materialize_uncertainty_reconcile_preserves_live_completed_source_path_lease(self) -> None:
        target, fence, lifecycle, common_dir_key = (
            self._materialize_uncertainty_fixture(
                create_worktree=True,
                expire_leases=False,
            )
        )
        retention = self._materialize_uncertainty_retention(target, lifecycle)
        owner = "runtime-deploy-source:materialize-test"
        path_key = f"path:{target}"
        obligations.close_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "outcome": "completed",
                "evidence": [
                    {
                        "acceptance_id": "source-materialized",
                        "status": "passed",
                        "source": "receipt",
                        "reference": (
                            f"runtime-deploy-source-materialized:{self.head}:"
                            "materialize-test"
                        ),
                        "sha256": "8" * 64,
                    }
                ],
                "closure_classification": {
                    "convergence_required": False,
                    "reason": "process_only",
                },
            }
        )
        common_lease = checkouts.resources.inspect_resource(common_dir_key)
        self.assertIsNotNone(common_lease)
        checkouts.resources.release_resources(
            owner,
            [common_dir_key],
            expected_leases=[common_lease],
        )
        path_lease_before = checkouts.resources.inspect_resource(path_key)
        self.assertIsNotNone(path_lease_before)

        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_success")
        self.assertTrue(target.exists())
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {str(lifecycle["checkout_key"]): retention},
        )
        self.assertIsNone(checkouts.resources.inspect_resource(common_dir_key))
        self.assertEqual(checkouts.resources.inspect_resource(path_key), path_lease_before)
    def test_materialize_uncertainty_reconcile_removes_expired_completed_source(self) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=True)
        )
        retention = self._materialize_uncertainty_retention(target, lifecycle)
        obligations.close_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "outcome": "completed",
                "evidence": [
                    {
                        "acceptance_id": "source-materialized",
                        "status": "passed",
                        "source": "receipt",
                        "reference": (
                            f"runtime-deploy-source-materialized:{self.head}:"
                            "materialize-test"
                        ),
                        "sha256": "8" * 64,
                    }
                ],
                "closure_classification": {
                    "convergence_required": False,
                    "reason": "process_only",
                },
            }
        )
        with patch.object(
            checkouts,
            "_now",
            return_value=int(retention["retention_until_unix"]),
        ):
            result = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "reconciled_success")
        self.assertTrue(result["readback"]["expired_completed_source_removed"])
        self.assertFalse(target.exists())
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {},
        )
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(status["state"], "completed")
        self.assertFalse(status["continuation_required"])
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_expired_completed_source_cleanup_retry_preserves_completed_obligation(
        self,
    ) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=True)
        )
        retention = self._materialize_uncertainty_retention(target, lifecycle)
        obligations.close_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "outcome": "completed",
                "evidence": [
                    {
                        "acceptance_id": "source-materialized",
                        "status": "passed",
                        "source": "receipt",
                        "reference": (
                            f"runtime-deploy-source-materialized:{self.head}:"
                            "materialize-test"
                        ),
                        "sha256": "8" * 64,
                    }
                ],
                "closure_classification": {
                    "convergence_required": False,
                    "reason": "process_only",
                },
            }
        )
        deadline = int(retention["retention_until_unix"])
        with patch.object(
            checkouts,
            "_now",
            return_value=deadline,
        ), patch.object(
            checkouts,
            "_release_retention_exact",
            return_value=False,
        ) as release_retention:
            first = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(first["state"], "still_fenced")
        self.assertIn(
            "materialize-recovery-retention-release-failed",
            first["readback"]["reason"],
        )
        release_retention.assert_called_once_with(retention)
        self.assertFalse(target.exists())
        self.assertEqual(
            obligations.status_obligation(
                "goo-runtime-deploy-source-materialize-test"
            )["state"],
            "completed",
        )
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {str(lifecycle["checkout_key"]): retention},
        )
        self.assertIsNotNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(
            [item["fence_id"] for item in checkouts._active_checkout_operation_uncertainties()],
            [fence["fence_id"]],
        )

        with patch.object(checkouts, "_now", return_value=deadline):
            retry = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(retry["state"], "reconciled")
        self.assertEqual(retry["outcome"], "reconciled_success")
        self.assertTrue(retry["readback"]["removed_recovery_worktree"])
        self.assertTrue(retry["readback"]["expired_completed_source_removed"])
        self.assertIsNotNone(retry["readback"]["recovery_removal_intent"])
        self.assertEqual(
            retry["readback"]["completed_obligation"]["state"],
            "completed",
        )
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {},
        )
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(status["state"], "completed")
        self.assertFalse(status["continuation_required"])
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_materialize_uncertainty_reconcile_removes_bound_retention(self) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=True)
        )
        retention = self._materialize_uncertainty_retention(target, lifecycle)
        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "reconciled_success")
        self.assertFalse(target.exists())
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {},
        )
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(status["resolution_disposition"], "resolved")
        self.assertFalse(status["continuation_required"])
        self.assertEqual(retention["expected_head"], self.head)

    def test_materialize_uncertainty_reconcile_retries_retention_release(self) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=True)
        )
        retention = self._materialize_uncertainty_retention(target, lifecycle)
        with patch.object(
            checkouts,
            "_release_retention_exact",
            return_value=False,
            create=True,
        ) as release_retention:
            first = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )
        self.assertEqual(first["state"], "still_fenced")
        self.assertIn("retention-release-failed", first["readback"]["reason"])
        release_retention.assert_called_once_with(retention)
        self.assertFalse(target.exists())
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {str(lifecycle["checkout_key"]): retention},
        )
        self.assertIsNotNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(
            [item["fence_id"] for item in checkouts._active_checkout_operation_uncertainties()],
            [fence["fence_id"]],
        )

        retry = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(retry["state"], "reconciled")
        self.assertEqual(retry["outcome"], "reconciled_success")
        self.assertTrue(retry["readback"]["removed_recovery_worktree"])
        self.assertIsNotNone(retry["readback"]["recovery_removal_intent"])
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {},
        )
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(status["resolution_disposition"], "resolved")
        self.assertFalse(status["continuation_required"])

    def _auto_source_cleanup_uncertainty_fixture(
        self,
        *,
        remove_source: bool,
    ) -> tuple[Path, dict[str, object], dict[str, object], dict[str, object], str]:
        target, materialize_fence, lifecycle, common_dir_key = (
            self._materialize_uncertainty_fixture(
                create_worktree=True,
                expire_leases=False,
            )
        )
        retention = self._materialize_uncertainty_retention(target, lifecycle)
        obligations.close_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "outcome": "completed",
                "evidence": [
                    {
                        "acceptance_id": "source-materialized",
                        "status": "passed",
                        "source": "receipt",
                        "reference": (
                            f"runtime-deploy-source-materialized:{self.head}:"
                            "materialize-test"
                        ),
                        "sha256": "8" * 64,
                    }
                ],
                "closure_classification": {
                    "convergence_required": False,
                    "reason": "process_only",
                },
            }
        )
        owner = "runtime-deploy-source:materialize-test"
        path_key = f"path:{target}"
        path_lease = checkouts.resources.inspect_resource(path_key)
        common_lease = checkouts.resources.inspect_resource(common_dir_key)
        self.assertIsNotNone(path_lease)
        self.assertIsNotNone(common_lease)
        checkouts._clear_checkout_operation_uncertainty(
            materialize_fence["fence_id"],
            outcome="confirmed_success",
            evidence={"test": "materialization-finalized"},
        )
        checkouts.resources.release_resources(
            owner,
            [common_dir_key],
            expected_leases=[common_lease],
        )
        cleanup_key = f"repo:{self.repo}:operation:worktree-remove:{target.name}"
        acquisition = checkouts.resources.acquire_resources(
            owner,
            [cleanup_key, common_dir_key],
            purpose="test auto source cleanup uncertainty",
            ttl_seconds=7200,
        )
        checkouts.AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK.parent.mkdir(
            parents=True, exist_ok=True
        )
        checkouts.AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK.touch(exist_ok=True)
        cleanup_fence = checkouts._persist_checkout_operation_uncertainty(
            lease=acquisition,
            checkout_key=str(lifecycle["checkout_key"]),
            owner_id=owner,
            operation="auto-source-cleanup",
            operation_id="9" * 64,
            evidence={
                "kind": "grabowski_auto_runtime_deploy_source_cleanup_uncertainty",
                "repo": str(self.repo.resolve()),
                "git_common_dir": str(checkouts._git_common_dir(self.repo)),
                "checkout_path": str(target),
                "checkout_key": str(lifecycle["checkout_key"]),
                "owner_id": owner,
                "expected_head": self.head,
                "expected_branch": None,
                "path_resource_key": path_key,
                "path_lease": path_lease,
                "effect_leases": [dict(item) for item in acquisition["leases"]],
                "source_identity_sha256": "9" * 64,
            },
        )
        if remove_source:
            self._git("worktree", "remove", str(target))
        return target, cleanup_fence, lifecycle, retention, path_key

    def test_auto_source_cleanup_uncertainty_reconciles_no_effect_under_live_leases(self) -> None:
        target, fence, lifecycle, retention, path_key = (
            self._auto_source_cleanup_uncertainty_fixture(remove_source=False)
        )
        path_lease_before = checkouts.resources.inspect_resource(path_key)
        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_no_effect")
        self.assertTrue(target.exists())
        self.assertEqual(
            checkouts.resources.inspect_resource(path_key),
            path_lease_before,
        )
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {str(lifecycle["checkout_key"]): retention},
        )
        self.assertIsNotNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_auto_source_cleanup_uncertainty_stays_fenced_while_owner_active(self) -> None:
        target, fence, lifecycle, retention, path_key = (
            self._auto_source_cleanup_uncertainty_fixture(remove_source=False)
        )
        path_lease_before = checkouts.resources.inspect_resource(path_key)
        descriptor = os.open(
            checkouts.AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK,
            os.O_RDWR | os.O_CLOEXEC,
        )
        try:
            checkouts.fcntl.flock(descriptor, checkouts.fcntl.LOCK_EX)
            result = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )
        finally:
            checkouts.fcntl.flock(descriptor, checkouts.fcntl.LOCK_UN)
            os.close(descriptor)
        self.assertEqual(result["state"], "still_fenced")
        self.assertEqual(
            result["readback"]["reason"],
            "auto-source-cleanup-owner-still-active",
        )
        self.assertTrue(target.exists())
        self.assertEqual(
            checkouts.resources.inspect_resource(path_key),
            path_lease_before,
        )
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {str(lifecycle["checkout_key"]): retention},
        )
        self.assertEqual(
            [item["fence_id"] for item in checkouts._active_checkout_operation_uncertainties()],
            [fence["fence_id"]],
        )

    def test_auto_source_cleanup_uncertainty_stays_fenced_after_effect_leases_drop_while_owner_active(
        self,
    ) -> None:
        target, fence, lifecycle, retention, path_key = (
            self._auto_source_cleanup_uncertainty_fixture(remove_source=True)
        )
        path_lease_before = checkouts.resources.inspect_resource(path_key)
        effect_leases = [dict(item) for item in fence["evidence"]["effect_leases"]]
        checkouts.resources.release_resources(
            str(fence["lease_owner_id"]),
            [str(item["resource_key"]) for item in effect_leases],
            expected_leases=effect_leases,
        )
        descriptor = os.open(
            checkouts.AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK,
            os.O_RDWR | os.O_CLOEXEC,
        )
        try:
            checkouts.fcntl.flock(descriptor, checkouts.fcntl.LOCK_EX)
            result = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )
        finally:
            checkouts.fcntl.flock(descriptor, checkouts.fcntl.LOCK_UN)
            os.close(descriptor)

        self.assertEqual(result["state"], "still_fenced")
        self.assertEqual(
            result["readback"]["reason"],
            "auto-source-cleanup-owner-still-active",
        )
        self.assertFalse(target.exists())
        self.assertEqual(
            checkouts.resources.inspect_resource(path_key),
            path_lease_before,
        )
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {str(lifecycle["checkout_key"]): retention},
        )
        self.assertIsNotNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(
            [item["fence_id"] for item in checkouts._active_checkout_operation_uncertainties()],
            [fence["fence_id"]],
        )

    def test_auto_source_cleanup_uncertainty_clears_dead_lease_fence_under_activity_guard(
        self,
    ) -> None:
        target, fence, lifecycle, _retention, path_key = (
            self._auto_source_cleanup_uncertainty_fixture(remove_source=True)
        )
        effect_leases = [dict(item) for item in fence["evidence"]["effect_leases"]]
        checkouts.resources.release_resources(
            str(fence["lease_owner_id"]),
            [str(item["resource_key"]) for item in effect_leases],
            expected_leases=effect_leases,
        )
        activity = {"depth": 0}

        @checkouts.contextmanager
        def tracked_activity_guard(_fence):
            activity["depth"] += 1
            try:
                yield True
            finally:
                activity["depth"] -= 1

        real_clear = checkouts._clear_checkout_operation_uncertainty

        def clear_while_guarded(*args, **kwargs):
            self.assertGreater(activity["depth"], 0)
            return real_clear(*args, **kwargs)

        with (
            patch.object(
                checkouts,
                "_auto_source_cleanup_activity_guard",
                tracked_activity_guard,
            ),
            patch.object(
                checkouts,
                "_clear_checkout_operation_uncertainty",
                side_effect=clear_while_guarded,
            ),
        ):
            result = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_success")
        self.assertEqual(activity["depth"], 0)
        self.assertFalse(target.exists())
        self.assertIsNone(checkouts.resources.inspect_resource(path_key))
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {},
        )
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_auto_source_cleanup_uncertainty_reconciles_success_under_live_leases(self) -> None:
        target, fence, lifecycle, _retention, path_key = (
            self._auto_source_cleanup_uncertainty_fixture(remove_source=True)
        )
        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_success")
        self.assertFalse(target.exists())
        self.assertIsNone(checkouts.resources.inspect_resource(path_key))
        self.assertEqual(
            checkouts._retention_records([str(lifecycle["checkout_key"])]),
            {},
        )
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])
    def test_materialize_uncertainty_reconcile_clears_proven_no_effect(self) -> None:
        target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=False)
        )
        self.assertFalse(target.exists())
        self.assertEqual(
            checkouts._materialize_uncertainty_readback(fence)["state"],
            "confirmed_no_effect",
        )
        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_no_effect")
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])
        obligation_status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertFalse(obligation_status["continuation_required"])
        self.assertEqual(obligation_status["resolution_disposition"], "resolved")

    def test_materialize_uncertainty_reconcile_resolves_existing_blocked_obligation(self) -> None:
        _target, fence, _lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=False)
        )
        obligations.close_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "outcome": "blocked",
                "evidence": [],
                "blockers": [
                    {
                        "code": "materialization-failed",
                        "detail": "Original scheduler already classified materialization as blocked.",
                        "reference": "auto-deploy-source:test",
                        "sha256": "7" * 64,
                    }
                ],
                "next_action": "Reconcile the durable checkout uncertainty fence.",
            }
        )
        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_no_effect")
        status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(status["state"], "blocked")
        self.assertEqual(status["resolution_disposition"], "resolved")
        self.assertFalse(status["continuation_required"])
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_materialize_uncertainty_reconcile_preserves_already_resolved_no_effect_obligation(
        self,
    ) -> None:
        _target, fence, _lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=False)
        )
        blocked = obligations.close_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "outcome": "blocked",
                "evidence": [],
                "blockers": [
                    {
                        "code": "materialization-failed",
                        "detail": "Scheduler proved the materialization had no effect.",
                        "reference": "auto-deploy-source:test",
                        "sha256": "7" * 64,
                    }
                ],
                "next_action": "No continuation is required after no-effect cleanup.",
            }
        )
        resolved = obligations.resolve_obligation(
            {
                "obligation_id": "goo-runtime-deploy-source-materialize-test",
                "disposition": "resolved",
                "evidence": [
                    {
                        "source": "receipt",
                        "reference": "auto-deploy-source-pre-effect:test",
                        "sha256": blocked["close_file_sha256"],
                    }
                ],
            }
        )
        resolution_sha256 = resolved["resolution_file_sha256"]

        result = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(result["state"], "reconciled")
        self.assertEqual(result["outcome"], "confirmed_no_effect")
        self.assertEqual(
            result["readback"]["obligation_recovery"]["obligation_state"],
            "blocked_terminal_preserved",
        )
        status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(status["state"], "blocked")
        self.assertEqual(status["resolution_disposition"], "resolved")
        self.assertFalse(status["continuation_required"])
        self.assertEqual(status["resolution_file_sha256"], resolution_sha256)
        self.assertEqual(
            status["resolution_evidence"],
            [
                {
                    "source": "receipt",
                    "reference": "auto-deploy-source-pre-effect:test",
                    "sha256": blocked["close_file_sha256"],
                }
            ],
        )
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_materialize_recovery_preserves_strategically_settled_obligation_states(
        self,
    ) -> None:
        _target, fence, _lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=False)
        )
        cases = [
            ("open", "deferred"),
            ("open", "superseded"),
            ("blocked", "deferred"),
        ]
        for state, disposition in cases:
            with self.subTest(state=state, disposition=disposition):
                status = {
                    "state": state,
                    "resolution_disposition": disposition,
                    "continuation_required": False,
                    "close_file_sha256": "c" * 64 if state == "blocked" else None,
                    "resolution_file_sha256": "d" * 64,
                }
                with (
                    patch.object(
                        obligations,
                        "status_obligation",
                        return_value=status,
                    ),
                    patch.object(obligations, "close_obligation") as close_obligation,
                    patch.object(obligations, "resolve_obligation") as resolve_obligation,
                ):
                    result = checkouts._resolve_materialize_recovery_obligation(
                        fence,
                        recovery_state="confirmed_no_effect",
                    )

                self.assertEqual(
                    result["obligation_state"],
                    f"{state}_resolution_preserved",
                )
                self.assertEqual(
                    result["resolution_file_sha256"],
                    status["resolution_file_sha256"],
                )
                close_obligation.assert_not_called()
                resolve_obligation.assert_not_called()

    def test_materialize_no_effect_recovery_accepts_missing_preopen_obligation(self) -> None:
        fence = {
            "fence_id": "f" * 32,
            "evidence": {
                "obligation_id": "goo-runtime-deploy-source-missing-test",
                "checkout_key": "a" * 64,
                "expected_head": "b" * 40,
            },
        }
        with patch.object(
            obligations,
            "status_obligation",
            side_effect=FileNotFoundError("obligation was never opened"),
        ), patch.object(
            obligations, "close_obligation"
        ) as close_obligation, patch.object(
            obligations, "resolve_obligation"
        ) as resolve_obligation:
            result = checkouts._resolve_materialize_recovery_obligation(
                fence,
                recovery_state="confirmed_no_effect",
            )
        self.assertEqual(result["obligation_state"], "absent_before_open")
        self.assertEqual(result["obligation_id"], fence["evidence"]["obligation_id"])
        close_obligation.assert_not_called()
        resolve_obligation.assert_not_called()

    def test_materialize_recovery_evidence_is_stable_across_retry_states(self) -> None:
        _target, fence, _lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=False)
        )
        first = checkouts._resolve_materialize_recovery_obligation(
            fence, recovery_state="reconciled_success"
        )
        second = checkouts._resolve_materialize_recovery_obligation(
            fence, recovery_state="confirmed_no_effect"
        )
        self.assertEqual(first["recovery_sha256"], second["recovery_sha256"])
        status = obligations.status_obligation(
            "goo-runtime-deploy-source-materialize-test"
        )
        self.assertEqual(status["resolution_disposition"], "resolved")
        self.assertFalse(status["continuation_required"])

    def test_materialize_uncertainty_reconcile_keeps_fence_when_obligation_recovery_fails(self) -> None:
        _target, fence, lifecycle, _common_dir_key = (
            self._materialize_uncertainty_fixture(create_worktree=False)
        )
        with patch.object(
            checkouts,
            "_resolve_materialize_recovery_obligation",
            side_effect=RuntimeError("obligation close unavailable"),
        ):
            result = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )
        self.assertEqual(result["state"], "still_fenced")
        self.assertIn(
            "obligation-recovery-failed",
            result["readback"]["reason"],
        )
        self.assertEqual(
            [item["fence_id"] for item in checkouts._active_checkout_operation_uncertainties()],
            [fence["fence_id"]],
        )
        self.assertIsNone(
            checkouts._strict_lifecycle_binding(str(lifecycle["checkout_key"]))
        )
        self.assertTrue(
            obligations.status_obligation(
                "goo-runtime-deploy-source-materialize-test"
            )["continuation_required"]
        )

    def test_uncertainty_persist_has_no_post_commit_secondary_readback(self) -> None:
        target = self.root / "worktrees" / "materialize-readback"
        common_dir = checkouts._git_common_dir(self.repo)
        owner = "runtime-deploy-source:materialize-readback"
        checkout_key = checkouts._checkout_key(common_dir, target)
        resource_keys = [f"path:{target}", f"path:{common_dir}"]
        acquisition = checkouts.resources.acquire_resources(
            owner,
            resource_keys,
            purpose="materialize uncertainty committed receipt",
            ttl_seconds=120,
        )
        with patch.object(
            checkouts,
            "_load_checkout_operation_uncertainty",
            side_effect=AssertionError("post-commit secondary readback must not run"),
        ):
            fence = checkouts._persist_checkout_operation_uncertainty(
                lease={
                    "owner_id": owner,
                    "leases": acquisition["leases"],
                },
                checkout_key=checkout_key,
                owner_id=owner,
                operation="materialize",
                operation_id="materialize-readback",
                evidence={
                    "repo": str(self.repo.resolve()),
                    "git_common_dir": str(common_dir),
                    "checkout_path": str(target),
                    "checkout_key": checkout_key,
                    "owner_id": owner,
                    "expected_head": self.head,
                    "expected_branch": None,
                    "obligation_id": "goo-runtime-deploy-source-materialize-readback",
                },
            )
        self.assertRegex(fence["fence_id"], r"^[0-9a-f]{32}$")
        stored = checkouts._load_checkout_operation_uncertainty(fence["fence_id"])
        self.assertEqual(stored, fence)
        self.assertEqual(set(fence["resource_keys"]), set(resource_keys))
        self.assertIsNone(fence["cleared_at_unix"])

    def test_uncertainty_clear_has_no_post_commit_secondary_readback(self) -> None:
        target = self.root / "worktrees" / "clear-readback"
        common_dir = checkouts._git_common_dir(self.repo)
        owner = "runtime-deploy-source:clear-readback"
        checkout_key = checkouts._checkout_key(common_dir, target)
        resource_keys = [f"path:{target}", f"path:{common_dir}"]
        acquisition = checkouts.resources.acquire_resources(
            owner,
            resource_keys,
            purpose="materialize uncertainty clearance receipt",
            ttl_seconds=120,
        )
        fence = checkouts._persist_checkout_operation_uncertainty(
            lease={"owner_id": owner, "leases": acquisition["leases"]},
            checkout_key=checkout_key,
            owner_id=owner,
            operation="materialize",
            operation_id="clear-readback",
            evidence={
                "repo": str(self.repo.resolve()),
                "git_common_dir": str(common_dir),
                "checkout_path": str(target),
                "checkout_key": checkout_key,
                "owner_id": owner,
                "expected_head": self.head,
                "expected_branch": None,
                "obligation_id": "goo-runtime-deploy-source-clear-readback",
            },
        )
        with patch.object(
            checkouts,
            "_load_checkout_operation_uncertainty",
            side_effect=AssertionError("post-commit secondary readback must not run"),
        ):
            cleared = checkouts._clear_checkout_operation_uncertainty(
                fence["fence_id"],
                outcome="confirmed_no_effect",
                evidence={"reason": "test"},
            )
        self.assertIsNotNone(cleared["cleared_at_unix"])
        stored = checkouts._load_checkout_operation_uncertainty(fence["fence_id"])
        self.assertEqual(stored, cleared)
        self.assertEqual(stored["clearance"]["outcome"], "confirmed_no_effect")

    def test_review_source_paths_distinguish_started_and_unstarted_reviews(self) -> None:
        root = self.root / "review-state"
        sessions = root / "first-party-self-reviews" / "sessions"
        plans = root / "self-review-executions" / "plans"
        plans.mkdir(parents=True)
        session = sessions / ("a" * 32)
        session.mkdir(parents=True)
        (session / "session.json").write_text(json.dumps({
            "kind": "grabowski_first_party_semantic_review_session_v1",
            "worktree": str(self.checkout),
        }))
        abandoned = self.root / "unstarted"
        legacy = self.root / "legacy"
        (plans / ("b" * 32 + ".json")).write_text(json.dumps({
            "kind": "grabowski_first_party_review_plan",
            "worktree": str(abandoned),
        }))
        (plans / ("c" * 32 + ".json")).write_text(json.dumps({
            "kind": "grabowski_self_review_execution_plan",
            "worktree": str(legacy),
        }))
        # Bypass only this class's isolation mock to exercise the real scanner.
        self.assertEqual(_review_source_paths_real(root), {str(self.checkout), str(legacy)})

    def test_review_source_independence_is_targeted_and_requires_exact_recoverable_proof(self) -> None:
        import grabowski_self_review_execution as review

        root = self.root / "review-state"
        session_id = "a" * 32
        batch_id = "b" * 32
        session_root = root / "first-party-self-reviews" / "sessions" / session_id
        session_root.mkdir(parents=True)
        audits = root / "self-review-executions" / "batches"
        audits.mkdir(parents=True)
        plans = root / "self-review-executions" / "plans"
        plans.mkdir()
        (self.checkout / "reviewed.txt").write_text("reviewed change")
        self._git("add", "reviewed.txt", cwd=self.checkout)
        self._git("commit", "-m", "reviewed change", cwd=self.checkout)
        reviewed_head = self._git("rev-parse", "HEAD", cwd=self.checkout).stdout.strip()
        (self.repo / "main.txt").write_text("divergent")
        self._git("add", "main.txt")
        self._git("commit", "-m", "divergent main")
        divergent = self._git("rev-parse", "HEAD").stdout.strip()
        binding = {
            "repo": "heimgewebe/repo", "pr": 1, "base_sha": self.head,
            "head_sha": reviewed_head, "diff_sha256": "c" * 64,
            "review_batch_id": batch_id, "review_purpose": "pull_request",
        }
        original = {
            "kind": review.FIRST_PARTY_SESSION_KIND,
            "worktree": str(self.checkout), "binding": binding,
            "expires_at_unix": int(time.time()) - 10,
        }
        original_audit = {
            **binding, "kind": "grabowski_self_review_audit",
            "review_origin": review.FIRST_PARTY_AUDIT_ORIGIN, "gate_verdict": "PASS",
            "review_pass_receipts": [{"session_id": session_id} for _ in review.REQUIRED_AXES],
        }
        unrelated = root / "first-party-self-reviews" / "sessions" / ("d" * 32)
        unrelated.mkdir()
        (unrelated / "session.json").write_text(json.dumps({
            "kind": review.FIRST_PARTY_SESSION_KIND, "worktree": str(self.root / "unrelated"),
        }))
        recovery_ref = checkouts.ARCHIVE_REF_ROOT + "/test/recovery/head"
        self._git("update-ref", recovery_ref, reviewed_head)
        verified_refs = checkouts._verify_recovery_refs(
            self.repo, [{"ref": recovery_ref, "target": reviewed_head}],
        )
        cases = ("valid", "active", "frozen", "missing_audit", "wrong_session",
                 "binding_drift", "rejected", "unreachable", "bad_signature",
                 "signed_record_drift", "verification_failed", "legacy",
                 "missing_recovery", "mismatched_recovery")
        for case in cases:
            with self.subTest(case=case):
                value = json.loads(json.dumps(original))
                audit = json.loads(json.dumps(original_audit))
                if case == "active":
                    value["expires_at_unix"] = int(time.time()) + 3600
                if case == "frozen":
                    value["binding"]["review_purpose"] = "post_merge_release"
                if case == "wrong_session":
                    audit["review_pass_receipts"][0]["session_id"] = "e" * 32
                if case == "binding_drift":
                    audit["diff_sha256"] = "0" * 64
                if case == "rejected":
                    audit["gate_verdict"] = "REJECT"
                if case == "unreachable":
                    value["binding"]["head_sha"] = audit["head_sha"] = divergent
                (session_root / "session.json").write_text(json.dumps(value))
                audit_path = audits / (batch_id + ".json")
                if case == "missing_audit":
                    audit_path.unlink(missing_ok=True)
                else:
                    audit_path.write_text(json.dumps(audit))
                legacy = plans / ("f" * 32 + ".json")
                if case == "legacy":
                    legacy.write_text(json.dumps({
                        "kind": "grabowski_self_review_execution_plan", "worktree": str(self.checkout),
                    }))
                else:
                    legacy.unlink(missing_ok=True)
                signed = {**value, "worktree": str(self.root / "different")} if case == "signed_record_drift" else value
                with (
                    patch.object(review, "_load_first_party_session_record",
                                 return_value=(signed, session_root),
                                 side_effect=ValueError("invalid signature") if case == "bad_signature" else None) as load,
                    patch.object(review, "review_receipt_errors",
                                 return_value=["invalid"] if case == "verification_failed" else []) as verify,
                ):
                    # The broad inventory never verifies the whole review history.
                    self.assertIn(str(self.checkout), _review_source_paths_real(root))
                    load.assert_not_called()
                    verify.assert_not_called()
                    result = _review_source_paths_real(
                        root, checkout_path=self.checkout, repo=self.repo,
                        expected_head=reviewed_head,
                        verified_recovery_refs=(
                            [] if case == "missing_recovery" else
                            [{**verified_refs[0], "present": False}]
                            if case == "mismatched_recovery" else verified_refs
                        ),
                    )
                    self.assertEqual(set() if case == "valid" else {str(self.checkout)}, result)
                    if case in {"valid", "verification_failed"}:
                        verify.assert_called_once()
                        self.assertEqual(self.repo, verify.call_args.kwargs["_repository"])
                        self.assertEqual(audit, verify.call_args.args[0])
                    else:
                        verify.assert_not_called()
                    if case not in {"valid", "verification_failed", "bad_signature", "signed_record_drift"}:
                        load.assert_not_called()

    def test_signed_review_source_independence_survives_native_worktree_removal(self) -> None:
        # Reuse the real signed-review fixture, not a mocked PASS verifier.
        import test_self_review_first_party as fixture

        f = fixture.FirstPartySemanticReviewTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        review = fixture.review
        canonical = f.repo
        state_root = f.root / "hygiene-state"
        state_root.mkdir(mode=0o700)
        f.state = state_root / "first-party-self-reviews"
        pool = f.root / ".grabowski-worktrees"
        pool.mkdir()
        target = pool / "historical-review"
        f._git("worktree", "add", "--detach", str(target), f.head)
        f.repo = target
        plan = f._first_party_plan()
        started = f._start_plan(plan)
        for number, axis in enumerate(review.REQUIRED_AXES, 1):
            f._submit_axis(started, axis, number)
        audit, receipts = f._seal_direct(plan)
        self.assertEqual("PASS", audit["gate_verdict"])
        archive = state_root / "self-review-executions"
        receipts.rename(archive)
        f.now += review.FIRST_PARTY_SESSION_TTL_SECONDS + 1
        allowed_signers = review._allowed_signers

        # Substitute only the temporary test trust configuration. All actual
        # signature, signed-record, Git and audit verification remains real.
        with (
            patch.object(review, "_allowed_signers",
                         side_effect=lambda *args, **kwargs: allowed_signers(
                             f.signers, root_owned=False)),
            patch.object(checkouts, "_now", return_value=f.now),
        ):
            self.assertIn(str(target), _review_source_paths_real(state_root))
            self.assertEqual({str(target)}, _review_source_paths_real(
                state_root, checkout_path=target, repo=canonical, expected_head=f.head,
            ))
            f.repo = canonical
            recovery_ref = checkouts.ARCHIVE_REF_ROOT + "/test/recovery/head"
            recovery_refs = [{"ref": recovery_ref, "target": f.head}]
            self.assertEqual({str(target)}, _review_source_paths_real(
                state_root, checkout_path=target, repo=canonical, expected_head=f.head,
                verified_recovery_refs=checkouts._verify_recovery_refs(canonical, recovery_refs),
            ))
            f._git("update-ref", recovery_ref, f.head)
            self.assertEqual(set(), _review_source_paths_real(
                state_root, checkout_path=target, repo=canonical, expected_head=f.head,
                verified_recovery_refs=checkouts._verify_recovery_refs(canonical, recovery_refs),
            ))
            f._git("worktree", "remove", str(target))
            self.assertFalse(target.exists())
            self.assertEqual(f.head, f._git("rev-parse", recovery_ref).strip())
            self.assertEqual([], review.review_receipt_errors(
                audit, _receipts=archive, _first_party_root=f.state,
                _repository=canonical, _now_unix=f.now,
            ))
            self.assertEqual(set(), _review_source_paths_real(
                state_root, checkout_path=target, repo=canonical, expected_head=f.head,
                verified_recovery_refs=checkouts._verify_recovery_refs(canonical, recovery_refs),
            ))

    def test_review_source_dependency_blocks_cleanup_and_late_dependency(self) -> None:
        self._publish_remote()
        archive = self._archive()["archive"]
        kwargs = dict(repo=str(self.repo), checkout_path=str(self.checkout),
                      owner_id="owner-a", archive_id=archive["archive_id"],
                      expected_head=self.head, expected_branch="topic")
        with patch.object(checkouts, "_review_source_paths", return_value={str(self.checkout)}):
            held = checkouts.grabowski_checkout_cleanup(**kwargs, dry_run=True)
            self.assertFalse(held["plan"]["safe_to_apply"])
            self.assertIn("review_source_dependency", held["plan"]["cleanup_blockers"])
            with self.assertRaisesRegex(RuntimeError, "required by existing review"):
                checkouts.grabowski_checkout_cleanup(
                    **kwargs, dry_run=False, plan_id=held["dry_run_record"]["plan_id"],
                    expected_plan_sha256=held["plan"]["plan_sha256"],
                    confirmation="remove-linked-checkout",
                )
        dry = checkouts.grabowski_checkout_cleanup(**kwargs, dry_run=True)
        self.assertTrue(dry["plan"]["safe_to_apply"])
        with patch.object(checkouts, "_review_source_paths",
                          side_effect=[set(), {str(self.checkout)}]):
            with self.assertRaisesRegex(RuntimeError, "required by existing review"):
                checkouts.grabowski_checkout_cleanup(
                    **kwargs, dry_run=False, plan_id=dry["dry_run_record"]["plan_id"],
                    expected_plan_sha256=dry["plan"]["plan_sha256"],
                    confirmation="remove-linked-checkout",
                )
        self.assertTrue(self.checkout.is_dir())
        self.assertEqual(self._git("rev-parse", "refs/heads/topic").stdout.strip(), self.head)

    def test_cleanup_requires_prior_dry_run_and_uses_plain_worktree_remove(self) -> None:
        self._publish_remote()
        archive = self._archive()["archive"]
        with self.assertRaisesRegex(ValueError, "plan_id"):
            checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=False,
                archive_id=archive["archive_id"],
                confirmation="remove-linked-checkout",
            )

        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=archive["archive_id"],
            expected_head=self.head,
            expected_branch="topic",
        )
        self.assertTrue(dry_run["plan"]["remote_secured"])
        self.assertTrue(dry_run["plan"]["safe_to_apply"])
        applied = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=False,
            plan_id=dry_run["dry_run_record"]["plan_id"],
            expected_plan_sha256=dry_run["plan"]["plan_sha256"],
            confirmation="remove-linked-checkout",
        )
        self.assertFalse(self.checkout.exists())
        self.assertEqual(
            self._git("rev-parse", "--verify", "refs/heads/topic").stdout.strip(),
            self.head,
        )
        self.assertNotIn("--force", applied["result"]["argv"])

    def test_cleanup_rechecks_physical_identity_after_resource_acquisition(self) -> None:
        archive = self._archive()["archive"]
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=archive["archive_id"],
            expected_head=self.head,
            expected_branch="topic",
            expected_physical_identity=expected_identity,
        )
        self.assertEqual(
            dry_run["plan"]["expected_physical_identity"], expected_identity
        )
        acquire = checkouts._acquire_checkout_resources
        release = checkouts._release_checkout_resources
        verify = checkouts.physical_checkout.verify_physical_checkout_identity
        acquired = [False]

        def acquire_then_mark(*args, **kwargs):
            lease = acquire(*args, **kwargs)
            acquired[0] = True
            return lease

        def verify_then_change(expected):
            if not acquired[0]:
                return verify(expected)
            raise checkouts.physical_checkout.PhysicalCheckoutIdentityError(
                "simulated replacement after resource acquisition"
            )

        with (
            patch.object(
                checkouts,
                "_acquire_checkout_resources",
                side_effect=acquire_then_mark,
            ) as acquire_mock,
            patch.object(
                checkouts, "_release_checkout_resources", wraps=release
            ) as release_mock,
            patch.object(
                checkouts.physical_checkout,
                "verify_physical_checkout_identity",
                side_effect=verify_then_change,
            ) as verify_mock,
            patch.object(
                checkouts.operator,
                "_run",
                side_effect=AssertionError(
                    "git worktree remove must not run after identity replacement"
                ),
            ),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "physical identity precondition failed"
            ):
                checkouts.grabowski_checkout_cleanup(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    dry_run=False,
                    plan_id=dry_run["dry_run_record"]["plan_id"],
                    expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                    expected_physical_identity=expected_identity,
                    confirmation="remove-linked-checkout",
                )

        self.assertTrue(self.checkout.exists())
        acquire_mock.assert_called_once()
        release_mock.assert_called_once()
        self.assertEqual(verify_mock.call_count, 2)

    def test_cleanup_no_effect_clearance_failure_retains_operation_lease(self) -> None:
        archive = self._archive()["archive"]
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(self.checkout)
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo), str(self.checkout), "owner-a", dry_run=True,
            archive_id=archive["archive_id"], expected_head=self.head, expected_branch="topic",
            expected_physical_identity=expected_identity,
        )
        real_acquire = checkouts._acquire_checkout_resources
        real_verify = checkouts.physical_checkout.verify_physical_checkout_identity
        acquired = [False]
        def acquire_then_mark(*args, **kwargs):
            lease = real_acquire(*args, **kwargs); acquired[0] = True; return lease
        def verify_then_drift(expected):
            if not acquired[0]: return real_verify(expected)
            raise checkouts.physical_checkout.PhysicalCheckoutIdentityError("simulated replacement after resource acquisition")
        with (
            patch.object(checkouts, "_acquire_checkout_resources", side_effect=acquire_then_mark),
            patch.object(checkouts.physical_checkout, "verify_physical_checkout_identity", side_effect=verify_then_drift),
            patch.object(checkouts, "_clear_checkout_operation_uncertainty", side_effect=sqlite3.OperationalError("simulated fence clearance failure")),
            patch.object(checkouts, "_release_checkout_resources") as release_mock,
            patch.object(checkouts.operator, "_run", side_effect=AssertionError("cleanup Git mutation must not run")),
        ):
            with self.assertRaisesRegex(sqlite3.OperationalError, "simulated fence clearance failure"):
                checkouts.grabowski_checkout_cleanup(
                    str(self.repo), str(self.checkout), "owner-a", dry_run=False,
                    plan_id=dry_run["dry_run_record"]["plan_id"],
                    expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                    expected_physical_identity=expected_identity, confirmation="remove-linked-checkout",
                )
        release_mock.assert_not_called()
        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1); self.assertEqual(fences[0]["operation"], "cleanup")

    def test_cleanup_retains_resources_when_git_mutation_outcome_is_unknown(self) -> None:
        archive = self._archive()["archive"]
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=archive["archive_id"],
            expected_head=self.head,
            expected_branch="topic",
            expected_physical_identity=expected_identity,
        )
        fake_lease = {"owner_id": "checkout-operation:test", "leases": []}
        with (
            patch.object(
                checkouts, "_acquire_checkout_resources", return_value=fake_lease
            ) as acquire_mock,
            patch.object(
                checkouts,
                "_git_mutate",
                side_effect=RuntimeError("simulated ambiguous git outcome"),
            ) as mutate_mock,
            patch.object(checkouts, "_release_checkout_resources") as release_mock,
        ):
            with self.assertRaisesRegex(
                RuntimeError, "simulated ambiguous git outcome"
            ):
                checkouts.grabowski_checkout_cleanup(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    dry_run=False,
                    plan_id=dry_run["dry_run_record"]["plan_id"],
                    expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                    expected_physical_identity=expected_identity,
                    confirmation="remove-linked-checkout",
                )

        acquire_mock.assert_called_once()
        mutate_mock.assert_called_once()
        release_mock.assert_not_called()
        self.assertTrue(self.checkout.exists())

    def test_cleanup_retains_resources_when_database_update_is_unknown(self) -> None:
        archive = self._archive()["archive"]
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=archive["archive_id"],
            expected_head=self.head,
            expected_branch="topic",
            expected_physical_identity=expected_identity,
        )
        fake_lease = {"owner_id": "checkout-operation:test", "leases": []}
        fake_result = {
            "argv": ["git", "worktree", "remove"],
            "returncode": 0,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
        }
        database_patch = patch.object(
            checkouts,
            "_database",
            side_effect=RuntimeError("simulated database failure after git success"),
        )

        def mutate_then_break_database(*args, **kwargs):
            database_patch.start()
            return fake_result

        try:
            with (
                patch.object(
                    checkouts, "_acquire_checkout_resources", return_value=fake_lease
                ) as acquire_mock,
                patch.object(
                    checkouts, "_git_mutate", side_effect=mutate_then_break_database
                ) as mutate_mock,
                patch.object(checkouts, "_release_checkout_resources") as release_mock,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "simulated database failure after git success"
                ):
                    checkouts.grabowski_checkout_cleanup(
                        str(self.repo),
                        str(self.checkout),
                        "owner-a",
                        dry_run=False,
                        plan_id=dry_run["dry_run_record"]["plan_id"],
                        expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                        expected_physical_identity=expected_identity,
                        confirmation="remove-linked-checkout",
                    )
        finally:
            database_patch.stop()

        acquire_mock.assert_called_once()
        mutate_mock.assert_called_once()
        release_mock.assert_not_called()
        self.assertTrue(self.checkout.exists())

    def test_archive_rechecks_physical_identity_after_resource_acquisition(self) -> None:
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        real_acquire = checkouts._acquire_checkout_resources
        real_verify = checkouts.physical_checkout.verify_physical_checkout_identity
        acquired = [False]

        def acquire_then_mark(*args, **kwargs):
            lease = real_acquire(*args, **kwargs)
            acquired[0] = True
            return lease

        def verify_then_drift(expected):
            if not acquired[0]:
                return real_verify(expected)
            raise checkouts.physical_checkout.PhysicalCheckoutIdentityError(
                "simulated replacement after resource acquisition"
            )

        with (
            patch.object(checkouts, "_acquire_checkout_resources", side_effect=acquire_then_mark),
            patch.object(
                checkouts.physical_checkout,
                "verify_physical_checkout_identity",
                side_effect=verify_then_drift,
            ) as verify_mock,
            patch.object(
                checkouts.operator,
                "_run",
                side_effect=AssertionError("archive Git mutation must not run"),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "physical identity precondition failed"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    "identity-bound archive",
                    int(time.time()) + 3600,
                    self.head,
                    "topic",
                    expected_physical_identity=expected_identity,
                )

        self.assertTrue(self.checkout.exists())
        self.assertGreaterEqual(verify_mock.call_count, 2)
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])
        with checkouts._database() as connection:
            row = connection.execute(
                "SELECT * FROM operation_uncertainty ORDER BY created_at_unix DESC LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertIsNotNone(row["cleared_at_unix"])
        clearance = checkouts.json.loads(row["clearance_json"])
        self.assertEqual(clearance["outcome"], "confirmed_no_effect")

    def test_archive_no_effect_clearance_failure_retains_operation_lease(self) -> None:
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(self.checkout)
        real_acquire = checkouts._acquire_checkout_resources
        real_verify = checkouts.physical_checkout.verify_physical_checkout_identity
        acquired = [False]
        def acquire_then_mark(*args, **kwargs):
            lease = real_acquire(*args, **kwargs); acquired[0] = True; return lease
        def verify_then_drift(expected):
            if not acquired[0]: return real_verify(expected)
            raise checkouts.physical_checkout.PhysicalCheckoutIdentityError("simulated replacement after resource acquisition")
        with (
            patch.object(checkouts, "_acquire_checkout_resources", side_effect=acquire_then_mark),
            patch.object(checkouts.physical_checkout, "verify_physical_checkout_identity", side_effect=verify_then_drift),
            patch.object(checkouts, "_clear_checkout_operation_uncertainty", side_effect=sqlite3.OperationalError("simulated fence clearance failure")),
            patch.object(checkouts, "_release_checkout_resources") as release_mock,
            patch.object(checkouts.operator, "_run", side_effect=AssertionError("archive Git mutation must not run")),
        ):
            with self.assertRaisesRegex(sqlite3.OperationalError, "simulated fence clearance failure"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo), str(self.checkout), "owner-a", "identity-bound archive",
                    int(time.time()) + 3600, self.head, "topic", expected_physical_identity=expected_identity,
                )
        release_mock.assert_not_called()
        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1); self.assertEqual(fences[0]["operation"], "archive")

    def test_archive_uncertainty_readback_accepts_absent_legacy_lifecycle(self) -> None:
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(self.checkout)
        def fail_archive_audit(record):
            if record.get("operation") == "checkout-archive":
                raise RuntimeError("simulated archive audit failure after durable archive")
        with patch.object(checkouts.base, "_append_audit", side_effect=fail_archive_audit):
            with self.assertRaisesRegex(RuntimeError, "simulated archive audit failure"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo), str(self.checkout), "owner-a", "diagnostic archive",
                    int(time.time()) + 3600, self.head, "topic", expected_physical_identity=expected_identity,
                )
        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1)
        self.assertIsNone(checkouts._lifecycle_bindings([fences[0]["checkout_key"]]).get(fences[0]["checkout_key"]))
        readback = checkouts._archive_uncertainty_readback(fences[0])
        self.assertEqual(readback["state"], "confirmed_success")

    def test_partial_archive_failure_remains_durably_fenced_after_lease_expiry(self) -> None:
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        original_create_ref = checkouts._create_recovery_ref
        calls = [0]

        def create_first_then_fail(repo, ref, target, **kwargs):
            calls[0] += 1
            if calls[0] == 1:
                return original_create_ref(repo, ref, target, **kwargs)
            raise RuntimeError("simulated second archive ref failure")

        with patch.object(
            checkouts, "_create_recovery_ref", side_effect=create_first_then_fail
        ):
            with self.assertRaisesRegex(RuntimeError, "second archive ref failure"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    "partial archive",
                    int(time.time()) + 3600,
                    self.head,
                    "topic",
                    expected_physical_identity=expected_identity,
                )

        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1)
        fence = fences[0]
        with checkouts.resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=? WHERE owner_id=?",
                (int(time.time()) - 1, fence["lease_owner_id"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "durably fenced"):
            checkouts._acquire_checkout_resources(
                owner_id="owner-a",
                repo_common_dir=self._common_dir(),
                checkout_path=self.checkout,
                purpose="must remain blocked",
                retention_until_unix=int(time.time()) + 3600,
                repo_path=self.repo,
                branch="topic",
                metadata={"test": "durable-archive-fence"},
            )
        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(
            len(checkouts._active_checkout_operation_uncertainties()), 1
        )

    def test_archive_confirmed_success_requires_exact_archived_lifecycle_identity(self) -> None:
        self._managed_binding(owner="owner-a")
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )

        def fail_archive_audit(record):
            if record.get("operation") == "checkout-archive":
                raise RuntimeError("simulated archive audit failure")

        with patch.object(checkouts.base, "_append_audit", side_effect=fail_archive_audit):
            with self.assertRaisesRegex(RuntimeError, "archive audit failure"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    "lifecycle exact-success binding",
                    int(time.time()) + 3600,
                    self.head,
                    "topic",
                    expected_physical_identity=expected_identity,
                )
        fence = checkouts._active_checkout_operation_uncertainties()[0]
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET repo_path=? WHERE checkout_key=?",
                (str(self.checkout.resolve()), fence["checkout_key"]),
            )
            connection.commit()

        readback = checkouts._archive_uncertainty_readback(fence)

        self.assertEqual(readback["state"], "still_fenced")
        self.assertEqual(readback["reason"], "archive-readback-mismatch")

    def test_partial_archive_manifest_and_refs_complete_atomically(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        checkouts.base._append_audit.reset_mock()

        readback = checkouts._archive_uncertainty_readback(fence)
        self.assertEqual(readback["state"], "recoverable_complete")
        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "reconciled")
        self.assertEqual(reconciliation["outcome"], "reconciled_success")
        archive = checkouts._load_archive(fence["operation_id"])
        self.assertEqual(archive["head"], self.head)
        self.assertEqual(archive["branch"], "topic")
        lifecycle = checkouts._strict_lifecycle_binding(fence["checkout_key"])
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["phase"], "archived")
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])
        checkouts.base._append_audit.assert_called_once()
        self.assertEqual(
            checkouts.base._append_audit.call_args.args[0]["outcome"],
            "reconciled_success",
        )

    def test_partial_archive_recovery_uses_captured_database_preimages(self) -> None:
        fence = self._partial_archive_after_manifest_without_db(
            advance_managed_checkout=True
        )
        evidence = fence["evidence"]
        lifecycle_preimage = evidence["lifecycle_preimage"]
        retention_preimage = evidence["retention_preimage"]

        self.assertIsInstance(lifecycle_preimage, dict)
        self.assertIsInstance(retention_preimage, dict)
        self.assertNotEqual(
            lifecycle_preimage["expected_head"],
            evidence["expected_head"],
        )
        self.assertNotEqual(
            retention_preimage["expected_head"],
            evidence["expected_head"],
        )

        readback = checkouts._archive_uncertainty_readback(fence)
        self.assertEqual(readback["state"], "recoverable_complete")

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "reconciled")
        self.assertEqual(reconciliation["outcome"], "reconciled_success")
        archive = checkouts._load_archive(fence["operation_id"])
        self.assertEqual(archive["head"], evidence["expected_head"])
        lifecycle = checkouts._strict_lifecycle_binding(fence["checkout_key"])
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["phase"], "archived")
        self.assertEqual(lifecycle["expected_head"], evidence["expected_head"])

    def test_partial_archive_missing_database_preimages_fails_closed(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        legacy_fence = dict(fence)
        legacy_evidence = dict(fence["evidence"])
        legacy_evidence.pop("lifecycle_preimage")
        legacy_evidence.pop("retention_preimage")
        legacy_fence["evidence"] = legacy_evidence

        assessment = checkouts._archive_partial_completion_assessment(legacy_fence)

        self.assertEqual(assessment["state"], "foreign_or_ambiguous")
        self.assertEqual(
            assessment["reason"],
            "archive-fence-missing-database-preimages",
        )

    def test_partial_archive_manifest_timestamp_may_cross_archive_id_second(self) -> None:
        base = datetime.now(timezone.utc).replace(microsecond=0)
        archive_id = f"{base.strftime('%Y%m%dT%H%M%SZ')}-abcdef123456"
        manifest_time = (base + timedelta(seconds=1)).isoformat()
        with (
            patch.object(checkouts, "_new_archive_id", return_value=archive_id),
            patch.object(checkouts, "_utc_timestamp", return_value=manifest_time),
        ):
            fence = self._partial_archive_after_manifest_without_db()

        readback = checkouts._archive_uncertainty_readback(fence)

        self.assertEqual(readback["state"], "recoverable_complete")

    def test_partial_archive_retention_may_expire_during_setup(self) -> None:
        base = int(time.time())
        retention_until = base + 5
        archive_started = datetime.fromtimestamp(base + 10, timezone.utc)
        archive_id = (
            f"{archive_started.strftime('%Y%m%dT%H%M%SZ')}-abcdef123456"
        )
        manifest_time = datetime.fromtimestamp(
            base + 11, timezone.utc
        ).isoformat()
        with (
            patch.object(checkouts, "_now", return_value=base),
            patch.object(checkouts, "_new_archive_id", return_value=archive_id),
            patch.object(checkouts, "_utc_timestamp", return_value=manifest_time),
        ):
            fence = self._partial_archive_after_manifest_without_db(
                retention_until_unix=retention_until
            )

        self.assertEqual(
            fence["evidence"]["archive_intent_validated_at_unix"],
            base,
        )
        self.assertLess(
            fence["evidence"]["archive_retention_until_unix"],
            int(archive_started.timestamp()),
        )
        readback = checkouts._archive_uncertainty_readback(fence)
        self.assertEqual(readback["state"], "recoverable_complete")

    def test_symbolic_recovery_ref_is_never_accepted_as_durable_pin(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        ref = fence["evidence"]["planned_recovery_refs"][0]["ref"]
        self._git("update-ref", "-d", ref)
        self._git("symbolic-ref", ref, "refs/heads/topic")

        verified = checkouts._verify_recovery_refs(
            self.repo,
            fence["evidence"]["planned_recovery_refs"],
        )
        symbolic = next(item for item in verified if item["ref"] == ref)
        self.assertTrue(symbolic["exists"])
        self.assertFalse(symbolic["direct"])
        self.assertFalse(symbolic["present"])

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(reconciliation["state"], "still_fenced")

    def test_partial_archive_completion_records_recovery_time(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        manifest_path = checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_created = int(
            datetime.fromisoformat(manifest["created_at"]).timestamp()
        )
        recovered_at = manifest_created + 120

        with patch.object(checkouts, "_now", return_value=recovered_at):
            reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(reconciliation["outcome"], "reconciled_success")
        self.assertEqual(
            reconciliation["readback"]["manifest_created_at_unix"],
            manifest_created,
        )
        self.assertEqual(
            reconciliation["readback"]["completed_at_unix"],
            recovered_at,
        )
        archive = checkouts._load_archive(fence["operation_id"])
        self.assertEqual(archive["created_at_unix"], recovered_at)
        lifecycle = checkouts._strict_lifecycle_binding(fence["checkout_key"])
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["archived_at_unix"], recovered_at)

    def test_partial_archive_fence_binds_purpose_and_retention(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        manifest_path = checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        self.assertEqual(
            fence["evidence"]["archive_purpose"],
            manifest["purpose"],
        )
        self.assertEqual(
            fence["evidence"]["archive_retention_until_unix"],
            manifest["retention_until_unix"],
        )

    def test_partial_archive_manifest_purpose_tamper_stays_fenced(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        manifest_path = checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["purpose"] = manifest["purpose"] + " tampered"
        manifest_path.write_text(
            json.dumps(manifest, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )

        readback = checkouts._archive_uncertainty_readback(fence)

        self.assertEqual(readback["state"], "still_fenced")
        self.assertEqual(readback["partial_state"], "foreign_or_ambiguous")
        self.assertEqual(
            readback["partial_reason"],
            "archive-manifest-metadata-binding-mismatch",
        )

    def test_partial_archive_manifest_retention_tamper_stays_fenced(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        manifest_path = checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["retention_until_unix"] += 60
        manifest_path.write_text(
            json.dumps(manifest, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )

        readback = checkouts._archive_uncertainty_readback(fence)

        self.assertEqual(readback["state"], "still_fenced")
        self.assertEqual(readback["partial_state"], "foreign_or_ambiguous")
        self.assertEqual(
            readback["partial_reason"],
            "archive-manifest-metadata-binding-mismatch",
        )

    def test_partial_archive_legacy_metadata_uses_exact_audit_proof(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        manifest_path = checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        legacy_evidence = dict(fence["evidence"])
        legacy_evidence.pop("archive_purpose")
        legacy_evidence.pop("archive_retention_until_unix")
        arguments = {
            "repo": str(self.repo),
            "checkout_path": str(self.checkout),
            "owner_id": "owner-a",
            "purpose": manifest["purpose"],
            "retention_until_unix": manifest["retention_until_unix"],
            "expected_head": self.head,
            "expected_branch": "topic",
            "expected_physical_identity": legacy_evidence[
                "expected_physical_identity"
            ],
        }
        arguments_sha256 = (
            checkouts.transport_roundtrip.canonical_arguments_sha256(arguments)
        )
        admitted = int(fence["created_at_unix"]) - 1
        admission_sha256 = "a" * 64
        records = [
            {
                "operation": "effect-admission",
                "tool": "grabowski_checkout_archive",
                "effect_class": "mutating",
                "arguments_sha256": arguments_sha256,
                "admission_sha256": admission_sha256,
                "admitted_at_unix": admitted,
                "timestamp_unix": admitted,
                "record_sha256": "b" * 64,
            },
            {
                "operation": "effect-completion",
                "admission_sha256": admission_sha256,
                "completion_class": "outcome_unknown",
                "completed_at_unix": int(fence["created_at_unix"]),
                "timestamp_unix": int(fence["created_at_unix"]),
                "record_sha256": "c" * 64,
            },
        ]

        with patch.object(
            checkouts,
            "_legacy_archive_audit_records",
            return_value=records,
        ):
            observed = checkouts._partial_archive_manifest(
                legacy_evidence,
                fence_created_at_unix=int(fence["created_at_unix"]),
            )

        self.assertEqual(observed["state"], "valid")
        self.assertEqual(
            observed["metadata_binding"]["source"],
            "verified-audit-effect-admission",
        )
        self.assertEqual(
            observed["metadata_binding"]["arguments_sha256"],
            arguments_sha256,
        )

    def test_partial_archive_legacy_repo_alias_without_raw_arguments_fails_closed(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        manifest_path = (
            checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        legacy_evidence = dict(fence["evidence"])
        legacy_evidence.pop("archive_purpose")
        legacy_evidence.pop("archive_retention_until_unix")
        legacy_evidence.pop("archive_intent_validated_at_unix")
        alias_arguments = {
            "repo": str(self.repo / ".git" / ".."),
            "checkout_path": str(self.checkout),
            "owner_id": "owner-a",
            "purpose": manifest["purpose"],
            "retention_until_unix": manifest["retention_until_unix"],
            "expected_head": self.head,
            "expected_branch": "topic",
            "expected_physical_identity": legacy_evidence[
                "expected_physical_identity"
            ],
        }
        alias_sha = checkouts.transport_roundtrip.canonical_arguments_sha256(
            alias_arguments
        )
        created = int(fence["created_at_unix"])
        records = [
            {
                "operation": "effect-admission",
                "tool": "grabowski_checkout_archive",
                "effect_class": "mutating",
                "arguments_sha256": alias_sha,
                "admission_sha256": "a" * 64,
                "admitted_at_unix": created - 1,
                "timestamp_unix": created - 1,
                "record_sha256": "b" * 64,
            },
            {
                "operation": "effect-completion",
                "admission_sha256": "a" * 64,
                "completion_class": "outcome_unknown",
                "completed_at_unix": created,
                "timestamp_unix": created,
                "record_sha256": "c" * 64,
            },
        ]

        with patch.object(
            checkouts,
            "_legacy_archive_audit_records",
            return_value=records,
        ):
            observed = checkouts._partial_archive_manifest(
                legacy_evidence,
                fence_created_at_unix=created,
            )

        self.assertEqual(observed["state"], "invalid")
        self.assertEqual(
            observed["reason"],
            "legacy-archive-audit-proof-not-unique",
        )

    def test_partial_archive_legacy_metadata_ambiguous_audit_proof_fails_closed(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        manifest_path = checkouts.ARCHIVE_ROOT / fence["operation_id"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        legacy_evidence = dict(fence["evidence"])
        legacy_evidence.pop("archive_purpose")
        legacy_evidence.pop("archive_retention_until_unix")
        candidates = checkouts._legacy_archive_argument_candidates(
            legacy_evidence,
            purpose=manifest["purpose"],
            retention_until_unix=manifest["retention_until_unix"],
        )
        arguments_sha256 = next(iter(candidates))
        created = int(fence["created_at_unix"])
        records = []
        for admission_sha256, marker in (("a" * 64, "b"), ("d" * 64, "e")):
            records.extend(
                [
                    {
                        "operation": "effect-admission",
                        "tool": "grabowski_checkout_archive",
                        "effect_class": "mutating",
                        "arguments_sha256": arguments_sha256,
                        "admission_sha256": admission_sha256,
                        "admitted_at_unix": created - 1,
                        "timestamp_unix": created - 1,
                        "record_sha256": marker * 64,
                    },
                    {
                        "operation": "effect-completion",
                        "admission_sha256": admission_sha256,
                        "completion_class": "outcome_unknown",
                        "completed_at_unix": created,
                        "timestamp_unix": created,
                        "record_sha256": ("c" if marker == "b" else "f") * 64,
                    },
                ]
            )

        with patch.object(
            checkouts,
            "_legacy_archive_audit_records",
            return_value=records,
        ):
            observed = checkouts._partial_archive_manifest(
                legacy_evidence,
                fence_created_at_unix=created,
            )

        self.assertEqual(observed["state"], "invalid")
        self.assertEqual(
            observed["reason"],
            "legacy-archive-audit-proof-not-unique",
        )

    def test_partial_archive_all_refs_without_manifest_is_rollback_candidate(self) -> None:
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        with patch.object(
            checkouts,
            "_archive_directory",
            side_effect=RuntimeError("simulated archive directory failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "archive directory failure"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    "refs only",
                    int(time.time()) + 3600,
                    self.head,
                    "topic",
                    expected_physical_identity=expected_identity,
                )
        fence = checkouts._active_checkout_operation_uncertainties()[0]
        self._expire_uncertainty_lease(fence)

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["readback"]["partial_state"], "rollback_candidate")
        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)

    def test_partial_archive_branch_ref_only_is_rollback_candidate(self) -> None:
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        with patch.object(
            checkouts,
            "_create_recovery_ref",
            side_effect=RuntimeError("simulated first archive ref failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "first archive ref failure"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    "branch ref only",
                    int(time.time()) + 3600,
                    self.head,
                    "topic",
                    expected_physical_identity=expected_identity,
                )
        fence = checkouts._active_checkout_operation_uncertainties()[0]
        branch_ref = fence["evidence"]["planned_recovery_refs"][1]["ref"]
        self._git("update-ref", branch_ref, self.head)
        self._expire_uncertainty_lease(fence)

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["readback"]["partial_state"], "rollback_candidate")

    def test_partial_archive_wrong_ref_target_is_contradictory(self) -> None:
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        with patch.object(
            checkouts,
            "_archive_directory",
            side_effect=RuntimeError("simulated archive directory failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "archive directory failure"):
                checkouts.grabowski_checkout_archive(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    "wrong ref target",
                    int(time.time()) + 3600,
                    self.head,
                    "topic",
                    expected_physical_identity=expected_identity,
                )
        fence = checkouts._active_checkout_operation_uncertainties()[0]
        self._git("commit", "--allow-empty", "-m", "alternate target")
        alternate = self._git("rev-parse", "HEAD").stdout.strip()
        head_ref = fence["evidence"]["planned_recovery_refs"][0]["ref"]
        self._git("update-ref", head_ref, alternate)
        self._expire_uncertainty_lease(fence)

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["readback"]["partial_state"], "contradictory")

    def test_partial_archive_unexpected_archive_entry_is_ambiguous(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        archive_dir = checkouts.ARCHIVE_ROOT / fence["operation_id"]
        (archive_dir / "foreign-effect").write_text("unexpected\n", encoding="utf-8")

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(
            reconciliation["readback"]["partial_state"], "foreign_or_ambiguous"
        )

    def test_partial_archive_dirty_checkout_stays_fenced(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        (self.checkout / "README.md").write_text("dirty\n", encoding="utf-8")

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["readback"]["partial_state"], "contradictory")

    def test_partial_archive_clean_head_drift_stays_fenced(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        self._git("commit", "--allow-empty", "-m", "checkout drift", cwd=self.checkout)

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["readback"]["partial_state"], "contradictory")

    def test_partial_archive_lifecycle_owner_drift_stays_fenced(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET owner_id='owner-b' WHERE checkout_key=?",
                (fence["checkout_key"],),
            )
            connection.commit()

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["readback"]["partial_state"], "contradictory")

    def test_partial_archive_retention_preimage_drift_stays_fenced(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET purpose='tampered retention' WHERE checkout_key=?",
                (fence["checkout_key"],),
            )
            connection.commit()

        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["readback"]["partial_state"], "contradictory")
        self.assertEqual(
            reconciliation["readback"]["partial_reason"],
            "archive-retention-preimage-mismatch",
        )

    def test_partial_archive_recovery_is_retry_safe_after_audit_failure(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()

        def fail_reconcile_audit(record):
            if record.get("operation") == "checkout-operation-uncertainty-reconcile":
                raise RuntimeError("simulated reconcile audit failure")

        with patch.object(
            checkouts.base, "_append_audit", side_effect=fail_reconcile_audit
        ):
            with self.assertRaisesRegex(RuntimeError, "reconcile audit failure"):
                checkouts.grabowski_checkout_uncertainty_reconcile(
                    fence["fence_id"],
                    "reconcile-checkout-operation-outcome",
                )

        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)
        archive = checkouts._load_archive(fence["operation_id"])
        self.assertEqual(archive["head"], self.head)
        retry = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(retry["state"], "reconciled")
        self.assertEqual(retry["outcome"], "confirmed_success")
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_partial_archive_recovery_audits_committed_completion_before_blocked_release(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        blocked = {
            "state": "blocked",
            "reason": "resource-lease-residue-conflict",
            "leases": [
                {
                    "resource_key": fence["resource_keys"][0],
                    "owner_id": "foreign-owner",
                    "expires_at_unix": int(time.time()) + 600,
                }
            ],
        }
        checkouts.base._append_audit.reset_mock()

        with patch.object(
            checkouts,
            "_prepare_uncertainty_fence_release",
            return_value=blocked,
        ):
            reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(reconciliation["reason"], "resource-lease-residue-conflict")
        self.assertEqual(reconciliation["readback"]["state"], "reconciled_success")
        archive = checkouts._load_archive(fence["operation_id"])
        self.assertEqual(archive["head"], self.head)
        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)
        checkouts.base._append_audit.assert_called_once()
        audit = checkouts.base._append_audit.call_args.args[0]
        self.assertEqual(audit["operation"], "checkout-operation-uncertainty-reconcile")
        self.assertEqual(audit["outcome"], "reconciled_success")
        self.assertEqual(audit["lease_preparation"], blocked)
        self.assertEqual(reconciliation["audit"], audit)

    def test_partial_archive_recovery_audits_committed_completion_when_postcondition_fails(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        real_readback = checkouts._archive_uncertainty_readback
        real_release = checkouts.resources.release_resources
        released_owners: list[str] = []

        def postcommit_readback(bound_fence, *, ignored_lease_owner_ids=()):
            if ignored_lease_owner_ids:
                return {
                    "state": "still_fenced",
                    "reason": "simulated-postcommit-readback-drift",
                }
            return real_readback(
                bound_fence,
                ignored_lease_owner_ids=ignored_lease_owner_ids,
            )

        def record_release(owner_id, resource_keys, **kwargs):
            released_owners.append(str(owner_id))
            return real_release(owner_id, resource_keys, **kwargs)

        checkouts.base._append_audit.reset_mock()
        with (
            patch.object(
                checkouts,
                "_archive_uncertainty_readback",
                side_effect=postcommit_readback,
            ),
            patch.object(
                checkouts.resources,
                "release_resources",
                side_effect=record_release,
            ),
            patch.object(
                checkouts,
                "_prepare_uncertainty_fence_release",
            ) as prepare_release,
        ):
            reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        prepare_release.assert_not_called()
        self.assertEqual(reconciliation["state"], "still_fenced")
        self.assertEqual(
            reconciliation["reason"],
            "partial-archive-completion-postcondition-failed",
        )
        self.assertEqual(
            reconciliation["readback"]["state"],
            "completion_committed_still_fenced",
        )
        self.assertTrue(
            reconciliation["readback"]["durable_completion_committed"]
        )
        self.assertFalse(reconciliation["readback"]["postcondition_confirmed"])
        self.assertFalse(reconciliation["readback"]["fence_release_allowed"])
        self.assertEqual(
            reconciliation["readback"]["readback"]["reason"],
            "simulated-postcommit-readback-drift",
        )

        archive = checkouts._load_archive(fence["operation_id"])
        self.assertEqual(archive["head"], self.head)
        retention = checkouts._retention_records([fence["checkout_key"]])[
            fence["checkout_key"]
        ]
        self.assertEqual(retention["expected_head"], self.head)
        lifecycle = checkouts._strict_lifecycle_binding(fence["checkout_key"])
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["phase"], "archived")
        self.assertEqual(lifecycle["expected_head"], self.head)
        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)

        checkouts.base._append_audit.assert_called_once()
        audit = checkouts.base._append_audit.call_args.args[0]
        self.assertEqual(
            audit["operation"],
            "checkout-operation-uncertainty-reconcile",
        )
        self.assertEqual(audit["outcome"], "completion_committed_still_fenced")
        self.assertTrue(audit["durable_completion_committed"])
        self.assertFalse(audit["postcondition_confirmed"])
        self.assertFalse(audit["fence_release_attempted"])
        self.assertEqual(audit["lease_preparation"]["state"], "not_attempted")
        self.assertEqual(reconciliation["audit"], audit)
        self.assertTrue(released_owners)
        self.assertTrue(
            all(
                owner.startswith(
                    f"checkout-reconcile:{fence['fence_id'][:16]}:"
                )
                for owner in released_owners
            )
        )

    def test_partial_archive_recovery_revalidates_followup_authority_at_commit(self) -> None:
        lane_id = "f" * 32
        evidence = {
            "terminal_state": "blocked_with_durable_followup",
            "evidence_sha256": "e" * 64,
        }
        authority_before = {
            "kind": "work_lane_blocked_followup_authority",
            "durable_followup_binding": {
                "task_revision": 3,
                "task_spec_sha256": "a" * 64,
                "task_state": "verified",
            },
            "authority_sha256": "1" * 64,
        }
        authority_at_commit = {
            "kind": "work_lane_blocked_followup_authority",
            "durable_followup_binding": {
                "task_revision": 4,
                "task_spec_sha256": "b" * 64,
                "task_state": "verified",
            },
            "authority_sha256": "2" * 64,
        }
        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=evidence,
            ),
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
                return_value=authority_before,
            ),
        ):
            fence = self._partial_archive_after_manifest_without_db(
                source_kind="work_lane",
                source_id=lane_id,
                completed_retained=True,
                blocked_followup_reconciliation=True,
            )
            assessment = checkouts._archive_partial_completion_assessment(fence)
        self.assertEqual("recoverable_complete", assessment["state"])
        self.assertEqual(
            fence["evidence"]["blocked_followup_archive_evidence"],
            assessment["blocked_followup_archive_evidence"],
        )
        self.assertEqual(
            authority_before,
            assessment["blocked_followup_archive_evidence"]["followup_authority"],
        )

        with (
            patch(
                "grabowski_checkout_terminal_sources.source_terminal_evidence",
                return_value=evidence,
            ),
            patch(
                "grabowski_checkout_terminal_sources.blocked_followup_binding_authority",
                side_effect=[authority_before, authority_at_commit],
            ) as archive_authority,
            self.assertRaisesRegex(
                RuntimeError,
                "archive authority changed during recovery commit",
            ),
        ):
            checkouts._complete_partial_archive(
                fence,
                expected_assessment_sha256=assessment["assessment_sha256"],
            )

        self.assertEqual(2, archive_authority.call_count)
        current = checkouts._lifecycle_bindings([fence["checkout_key"]])[
            fence["checkout_key"]
        ]
        self.assertEqual("completed_retained", current["phase"])
        self.assertEqual({}, checkouts._latest_archives([fence["checkout_key"]]))
        self.assertEqual(
            1,
            len(checkouts._active_checkout_operation_uncertainties()),
        )

    def test_partial_archive_recovery_database_failure_rolls_back_and_retries(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        real_mark = checkouts._mark_checkout_archived_in_connection
        checkouts.base._append_audit.reset_mock()

        with patch.object(
            checkouts,
            "_mark_checkout_archived_in_connection",
            side_effect=RuntimeError("simulated recovery database failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "recovery database failure"):
                checkouts.grabowski_checkout_uncertainty_reconcile(
                    fence["fence_id"],
                    "reconcile-checkout-operation-outcome",
                )

        with self.assertRaises(ValueError):
            checkouts._load_archive(fence["operation_id"])
        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)
        checkouts.base._append_audit.assert_not_called()
        with patch.object(
            checkouts,
            "_mark_checkout_archived_in_connection",
            side_effect=real_mark,
        ):
            retry = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )
        self.assertEqual(retry["state"], "reconciled")
        self.assertEqual(retry["outcome"], "reconciled_success")
        checkouts.base._append_audit.assert_called_once()


    def test_partial_archive_readback_can_ignore_exact_recovery_owner(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        recovery = checkouts._acquire_uncertainty_recovery_resources(fence)
        try:
            blocked = checkouts._archive_uncertainty_readback(fence)
            self.assertEqual(blocked["state"], "still_fenced")
            self.assertEqual(blocked["partial_state"], "foreign_or_ambiguous")
            self.assertEqual(
                blocked["partial_reason"],
                "archive-recovery-coordination-blocked",
            )

            ignored = checkouts._archive_uncertainty_readback(
                fence,
                ignored_lease_owner_ids=(str(recovery["owner_id"]),),
            )
            self.assertEqual(ignored["state"], "recoverable_complete")
        finally:
            checkouts.resources.release_resources(
                recovery["owner_id"],
                [item["resource_key"] for item in recovery["leases"]],
                expected_leases=list(recovery["leases"]),
            )

    def test_partial_archive_completion_postcommit_readback_ignores_recovery_owner(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        assessment = checkouts._archive_partial_completion_assessment(fence)
        self.assertEqual(assessment["state"], "recoverable_complete")
        observed_owner_ids: list[tuple[str, ...]] = []

        def confirmed_readback(bound_fence, *, ignored_lease_owner_ids=()):
            self.assertEqual(bound_fence["fence_id"], fence["fence_id"])
            observed_owner_ids.append(tuple(ignored_lease_owner_ids))
            return {
                "state": "confirmed_success",
                "verified_recovery_refs": assessment["verified_recovery_refs"],
            }

        with patch.object(
            checkouts,
            "_archive_uncertainty_readback",
            side_effect=confirmed_readback,
        ):
            completed = checkouts._complete_partial_archive(
                fence,
                expected_assessment_sha256=assessment["assessment_sha256"],
            )

        self.assertEqual(completed["state"], "reconciled_success")
        self.assertEqual(len(observed_owner_ids), 1)
        self.assertEqual(len(observed_owner_ids[0]), 1)
        self.assertTrue(
            observed_owner_ids[0][0].startswith(
                f"checkout-reconcile:{fence['fence_id'][:16]}:"
            )
        )

    def test_partial_archive_concurrent_recovery_attempt_conflicts(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        first = checkouts._acquire_uncertainty_recovery_resources(fence)
        try:
            with self.assertRaises(checkouts.resources.ResourceConflict):
                checkouts._acquire_uncertainty_recovery_resources(fence)
        finally:
            checkouts.resources.release_resources(
                first["owner_id"],
                [item["resource_key"] for item in first["leases"]],
                expected_leases=list(first["leases"]),
            )

    def test_partial_archive_recovery_release_is_snapshot_guarded(self) -> None:
        fence = self._partial_archive_after_manifest_without_db()
        real_release = checkouts.resources.release_resources
        recovery_releases: list[list[dict[str, object]] | None] = []

        def release(owner_id, resource_keys, **kwargs):
            if str(owner_id).startswith("checkout-reconcile:"):
                recovery_releases.append(kwargs.get("expected_leases"))
            return real_release(owner_id, resource_keys, **kwargs)

        with patch.object(
            checkouts.resources,
            "release_resources",
            side_effect=release,
        ):
            reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(reconciliation["state"], "reconciled")
        self.assertEqual(reconciliation["outcome"], "reconciled_success")
        self.assertEqual(len(recovery_releases), 1)
        snapshots = recovery_releases[0]
        self.assertIsInstance(snapshots, list)
        self.assertEqual(
            {item["resource_key"] for item in snapshots},
            set(fence["resource_keys"]),
        )
        self.assertTrue(
            all(
                item["owner_id"].startswith("checkout-reconcile:")
                for item in snapshots
            )
        )

    def test_partial_archive_retry_reclaims_expired_owned_recovery_residue(self) -> None:
        fence, recovery_owner = self._strand_recovery_lease_after_archive_commit()
        with checkouts.resources._database() as connection:
            row = connection.execute(
                "SELECT MAX(expires_at_unix) AS expires_at_unix "
                "FROM leases WHERE owner_id=?",
                (recovery_owner,),
            ).fetchone()
        self.assertIsNotNone(row)
        expired_now = int(row["expires_at_unix"]) + 1

        with patch.object(checkouts, "_now", return_value=expired_now):
            retry = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(retry["state"], "reconciled")
        self.assertEqual(retry["outcome"], "confirmed_success")
        reclaimed = retry["lease_preparation"]["reclaimed_recovery_leases"]
        self.assertEqual(
            {item["resource_key"] for item in reclaimed},
            set(fence["resource_keys"]),
        )
        with checkouts.resources._database() as connection:
            remaining = connection.execute(
                "SELECT 1 FROM leases WHERE owner_id=?",
                (recovery_owner,),
            ).fetchall()
        self.assertEqual(remaining, [])

    def test_partial_archive_retry_blocks_live_recovery_residue(self) -> None:
        fence, recovery_owner = self._strand_recovery_lease_after_archive_commit()

        retry = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )

        self.assertEqual(retry["state"], "still_fenced")
        self.assertEqual(retry["reason"], "recovery-lease-still-live")
        self.assertEqual(
            {item["owner_id"] for item in retry["lease_preparation"]["leases"]},
            {recovery_owner},
        )
        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)

    def test_partial_archive_retry_keeps_expired_foreign_residue_fenced(self) -> None:
        fence, recovery_owner = self._strand_recovery_lease_after_archive_commit()
        foreign_owner = "foreign-recovery-residue"
        with checkouts.resources._database() as connection:
            connection.execute(
                "UPDATE leases SET owner_id=? WHERE owner_id=?",
                (foreign_owner, recovery_owner),
            )
            row = connection.execute(
                "SELECT MAX(expires_at_unix) AS expires_at_unix "
                "FROM leases WHERE owner_id=?",
                (foreign_owner,),
            ).fetchone()
            connection.commit()
        self.assertIsNotNone(row)
        expired_now = int(row["expires_at_unix"]) + 1

        with patch.object(checkouts, "_now", return_value=expired_now):
            retry = checkouts.grabowski_checkout_uncertainty_reconcile(
                fence["fence_id"],
                "reconcile-checkout-operation-outcome",
            )

        self.assertEqual(retry["state"], "still_fenced")
        self.assertEqual(retry["reason"], "resource-lease-residue-conflict")
        self.assertEqual(
            {item["owner_id"] for item in retry["lease_preparation"]["leases"]},
            {foreign_owner},
        )
        self.assertEqual(len(checkouts._active_checkout_operation_uncertainties()), 1)

    def test_cleanup_unknown_outcome_remains_durably_fenced_after_lease_expiry(self) -> None:
        archive = self._archive()["archive"]
        expected_identity = checkouts.physical_checkout.capture_physical_checkout_identity(
            self.checkout
        )
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=archive["archive_id"],
            expected_head=self.head,
            expected_branch="topic",
            expected_physical_identity=expected_identity,
        )
        with patch.object(
            checkouts,
            "_git_mutate",
            side_effect=RuntimeError("simulated ambiguous cleanup mutation"),
        ):
            with self.assertRaisesRegex(RuntimeError, "ambiguous cleanup mutation"):
                checkouts.grabowski_checkout_cleanup(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    dry_run=False,
                    plan_id=dry_run["dry_run_record"]["plan_id"],
                    expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                    expected_physical_identity=expected_identity,
                    confirmation="remove-linked-checkout",
                )

        fences = checkouts._active_checkout_operation_uncertainties()
        self.assertEqual(len(fences), 1)
        fence = fences[0]
        self.assertEqual(fence["operation"], "cleanup")
        with checkouts.resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=? WHERE owner_id=?",
                (int(time.time()) - 1, fence["lease_owner_id"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "durably fenced"):
            checkouts._acquire_checkout_resources(
                owner_id="owner-a",
                repo_common_dir=self._common_dir(),
                checkout_path=self.checkout,
                purpose="must remain blocked",
                retention_until_unix=int(time.time()) + 3600,
                repo_path=self.repo,
                branch="topic",
                metadata={"test": "durable-cleanup-fence"},
            )
        reconciliation = checkouts.grabowski_checkout_uncertainty_reconcile(
            fence["fence_id"],
            "reconcile-checkout-operation-outcome",
        )
        self.assertEqual(reconciliation["state"], "reconciled")
        self.assertEqual(reconciliation["outcome"], "confirmed_no_effect")
        self.assertEqual(checkouts._active_checkout_operation_uncertainties(), [])

    def test_cleanup_plan_remains_valid_when_only_archive_age_advances(self) -> None:
        archive = self._archive()["archive"]
        assert isinstance(archive, dict)
        base = (
            int(archive["created_at_unix"])
            + checkouts.CHECKOUT_CLEANUP_GRACE_SECONDS
            + 100
        )
        current_time = [base]

        with patch.object(checkouts, "_now", side_effect=lambda: current_time[0]):
            dry_run = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=self.head,
                expected_branch="topic",
            )
            current_time[0] = base + 1
            applied = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=False,
                plan_id=dry_run["dry_run_record"]["plan_id"],
                expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                confirmation="remove-linked-checkout",
            )

        self.assertEqual(dry_run["plan"]["schema_version"], 3)
        self.assertEqual(
            dry_run["plan"]["archive_created_at_unix"],
            archive["created_at_unix"],
        )
        self.assertEqual(
            dry_run["plan"]["plan_hash_excludes"],
            ["archive_age_seconds", "remote_secured", "remote_secured_refs"],
        )
        self.assertEqual(
            dry_run["plan"]["archive_age_seconds"],
            checkouts.CHECKOUT_CLEANUP_GRACE_SECONDS + 100,
        )
        self.assertEqual(
            applied["plan"]["archive_age_seconds"],
            checkouts.CHECKOUT_CLEANUP_GRACE_SECONDS + 101,
        )
        self.assertEqual(
            dry_run["plan"]["plan_sha256"],
            applied["plan"]["plan_sha256"],
        )
        self.assertFalse(self.checkout.exists())

    def test_cleanup_plan_ignores_diagnostic_remote_observation_drift(self) -> None:
        archive = self._archive()["archive"]
        assert isinstance(archive, dict)
        observations = [
            {
                "remote_secured": True,
                "remote_secured_refs": ["refs/remotes/origin/topic"],
            },
            {
                "remote_secured": False,
                "remote_secured_refs": [],
            },
        ]
        observation_index = [0]

        def observe(*_args: object, **_kwargs: object) -> dict[str, object]:
            index = min(observation_index[0], len(observations) - 1)
            observation_index[0] += 1
            return dict(observations[index])

        with patch.object(checkouts, "_remote_secured_observation", side_effect=observe):
            dry_run = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=self.head,
                expected_branch="topic",
            )
            applied = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=False,
                plan_id=dry_run["dry_run_record"]["plan_id"],
                expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                confirmation="remove-linked-checkout",
            )

        self.assertTrue(dry_run["plan"]["remote_secured"])
        self.assertFalse(applied["plan"]["remote_secured"])
        self.assertEqual(
            dry_run["plan"]["plan_sha256"],
            applied["plan"]["plan_sha256"],
        )
        self.assertFalse(self.checkout.exists())

    def test_schema_one_cleanup_dry_run_is_intentionally_stale(self) -> None:
        archive = self._archive()["archive"]
        assert isinstance(archive, dict)
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=archive["archive_id"],
            expected_head=self.head,
            expected_branch="topic",
        )
        legacy_plan = dict(dry_run["plan"])
        legacy_plan.pop("plan_sha256")
        legacy_plan.pop("archive_created_at_unix")
        legacy_plan.pop("plan_hash_excludes")
        legacy_plan["schema_version"] = 1
        legacy_hash = checkouts._sha256_json(legacy_plan)
        plan_id = dry_run["dry_run_record"]["plan_id"]
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE dry_runs SET plan_sha256=?, plan_json=? WHERE plan_id=?",
                (legacy_hash, checkouts._canonical_json(legacy_plan), plan_id),
            )
            connection.commit()

        with self.assertRaisesRegex(RuntimeError, "dry-run is stale"):
            checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=False,
                plan_id=plan_id,
                expected_plan_sha256=legacy_hash,
                confirmation="remove-linked-checkout",
            )

        self.assertTrue(self.checkout.exists())

    def test_cleanup_plan_still_rejects_new_coordination_blocker(self) -> None:
        archive = self._archive()["archive"]
        assert isinstance(archive, dict)
        clear = checkouts._coordination_result([], [], [])
        blocked = checkouts._coordination_result(
            [
                {
                    "resource_key": f"path:{self.checkout}",
                    "owner_id": "foreign-owner",
                    "blocking": True,
                }
            ],
            [],
            [],
        )
        with patch.object(
            checkouts,
            "_linked_checkout_coordination",
            side_effect=[clear, blocked],
        ):
            dry_run = checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=self.head,
                expected_branch="topic",
            )
            with self.assertRaisesRegex(RuntimeError, "dry-run is stale"):
                checkouts.grabowski_checkout_cleanup(
                    str(self.repo),
                    str(self.checkout),
                    "owner-a",
                    dry_run=False,
                    plan_id=dry_run["dry_run_record"]["plan_id"],
                    expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                    confirmation="remove-linked-checkout",
                )

        self.assertTrue(self.checkout.exists())

    def test_running_task_blocks_cleanup_apply(self) -> None:
        archive = self._archive()["archive"]
        with checkouts.tasks._database() as connection:
            connection.execute(
                """
                INSERT INTO tasks(
                    task_id, host, unit, attempt, state, resume_policy,
                    argv_json, argv_sha256, cwd, runtime_seconds,
                    cpu_weight, io_weight, memory_max_bytes,
                    created_at_unix, updated_at_unix, launcher_json,
                    last_observation_json, resource_keys_json, lease_owner_id
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "a" * 24,
                    "local",
                    "grabowski-task-" + "a" * 24 + "-a1.service",
                    1,
                    "running",
                    "manual",
                    '["/bin/true"]',
                    "b" * 64,
                    str(self.checkout),
                    60,
                    100,
                    100,
                    None,
                    int(time.time()),
                    int(time.time()),
                    "{}",
                    None,
                    "[]",
                    "task:" + "a" * 24,
                ),
            )
            connection.commit()
        dry_run = checkouts.grabowski_checkout_cleanup(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            dry_run=True,
            archive_id=archive["archive_id"],
        )
        self.assertFalse(dry_run["plan"]["safe_to_apply"])
        self.assertEqual(dry_run["plan"]["coordination"]["blocking_counts"]["tasks"], 1)
        with self.assertRaisesRegex(RuntimeError, "active work"):
            checkouts.grabowski_checkout_cleanup(
                str(self.repo),
                str(self.checkout),
                "owner-a",
                dry_run=False,
                plan_id=dry_run["dry_run_record"]["plan_id"],
                expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                confirmation="remove-linked-checkout",
            )

    def test_completed_retained_threshold_is_advisory_for_terminal_transition(self) -> None:
        common_dir = self._common_dir()
        first_path = self.root / "worktrees" / "first-managed"
        second_path = self.root / "worktrees" / "second-managed"
        with patch.object(checkouts, "MAX_COMPLETED_RETAINED_CHECKOUTS_PER_REPO", 1):
            first = checkouts._reserve_checkout_lifecycle(
                repo_common_dir=common_dir,
                repo_path=self.repo,
                checkout_path=first_path,
                owner_id="owner-a",
                purpose="first",
                source_kind="bureau_task",
                source_id="T1",
                artifact_class="operator_worktree",
                retention_until_unix=int(time.time()) + 3600,
                expected_head=self.head,
                expected_branch="topic-one",
            )
            second = checkouts._reserve_checkout_lifecycle(
                repo_common_dir=common_dir,
                repo_path=self.repo,
                checkout_path=second_path,
                owner_id="owner-a",
                purpose="second",
                source_kind="bureau_task",
                source_id="T2",
                artifact_class="operator_worktree",
                retention_until_unix=int(time.time()) + 3600,
                expected_head=self.head,
                expected_branch="topic-two",
            )
            for binding, purpose, branch in (
                (first, "first", "topic-one"),
                (second, "second", "topic-two"),
            ):
                checkouts._upsert_retention(
                    checkout_key=binding["checkout_key"],
                    repo_common_dir=common_dir,
                    repo_path=self.repo,
                    checkout_path=Path(binding["checkout_path"]),
                    owner_id="owner-a",
                    purpose=purpose,
                    retention_until_unix=int(time.time()) + 3600,
                    expected_head=self.head,
                    expected_branch=branch,
                )
            checkouts._mark_checkout_completed_retained(
                checkout_key=first["checkout_key"],
                owner_id="owner-a",
                expected_head=self.head,
                expected_branch="topic-one",
            )
            second_completed = checkouts._mark_checkout_completed_retained(
                checkout_key=second["checkout_key"],
                owner_id="owner-a",
                expected_head=self.head,
                expected_branch="topic-two",
            )
        bindings = checkouts._lifecycle_bindings(
            [first["checkout_key"], second["checkout_key"]]
        )
        self.assertEqual(bindings[first["checkout_key"]]["phase"], "completed_retained")
        self.assertEqual(bindings[second["checkout_key"]]["phase"], "completed_retained")
        self.assertEqual(second_completed["limit"]["count_before"], 1)
        self.assertEqual(second_completed["limit"]["maximum"], 1)
        self.assertEqual(
            second_completed["limit"]["enforcement"],
            "advisory_hygiene_threshold",
        )
        self.assertTrue(second_completed["limit"]["over_threshold_before_transition"])
        capacity = checkouts.active_capacity_projection(self.repo)
        self.assertEqual(capacity["used"], 0)
        self.assertEqual(capacity["free"], checkouts.MAX_ACTIVE_CHECKOUTS_PER_REPO)
        with checkouts._database() as connection:
            retained = connection.execute(
                "SELECT count(*) FROM retention "
                "WHERE checkout_key IN (?, ?) AND retention_until_unix>?",
                (first["checkout_key"], second["checkout_key"], int(time.time())),
            ).fetchone()[0]
        self.assertEqual(retained, 2)
        self.assertTrue(self.checkout.is_dir())


    def test_retain_renews_exact_expired_lane_checkout_without_releasing_lease(self) -> None:
        owner = "lane:" + "a" * 32
        purpose = "frozen candidate same-lane renewal"
        now = int(time.time())
        initial_deadline = now + 60
        renewed_deadline = now + 3600
        common_dir = self._common_dir()
        lifecycle = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=self.checkout,
            owner_id=owner,
            purpose=purpose,
            source_kind="thread_focus",
            source_id="pr1649-original-candidate",
            artifact_class="implementation-worktree",
            retention_until_unix=initial_deadline,
            expected_head=self.head,
            expected_branch="topic",
        )
        checkouts._upsert_retention(
            checkout_key=lifecycle["checkout_key"],
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=self.checkout,
            owner_id=owner,
            purpose=purpose,
            retention_until_unix=initial_deadline,
            expected_head=self.head,
            expected_branch="topic",
        )
        path_key = f"path:{self.checkout}"
        branch_key = f"repo:{self.repo}:branch:topic"
        checkouts.resources.acquire_resources(
            owner, [path_key, branch_key], purpose=purpose, ttl_seconds=5400
        )
        old_path_lease = checkouts.resources.inspect_resource(path_key)
        with patch.object(checkouts, "_now", return_value=now + 90):
            result = checkouts.grabowski_checkout_retain(
                str(self.repo), str(self.checkout), owner, purpose,
                renewed_deadline, self.head, "topic",
            )
        self.assertEqual(result["retention"]["retention_until_unix"], renewed_deadline)
        self.assertEqual(result["lifecycle"]["retention_until_unix"], renewed_deadline)
        self.assertEqual(result["lifecycle"]["source"], lifecycle["source"])
        self.assertEqual(result["lifecycle"]["owner_id"], owner)
        self.assertEqual(result["lifecycle"]["checkout_key"], lifecycle["checkout_key"])
        self.assertEqual(
            checkouts.resources.inspect_resource(path_key),
            old_path_lease,
            "the active Work-Lane path lease must never be released or replaced",
        )
        self.assertEqual(result["lease"]["owner_id"], owner)
        self.assertFalse(result["lease_release"]["released"])
        with self.assertRaisesRegex(PermissionError, "another owner"):
            checkouts.grabowski_checkout_retain(
                str(self.repo), str(self.checkout), "owner-b", "foreign",
                renewed_deadline + 60, self.head, "topic",
            )

    def test_retention_can_protect_dirty_checkout_and_rejects_foreign_owner(self) -> None:
        (self.checkout / "untracked.txt").write_text("preserve me\n", encoding="utf-8")
        retained_until = int(time.time()) + 3600
        first = checkouts.grabowski_checkout_retain(
            str(self.repo), str(self.checkout), "owner-a", "unfinished work",
            retained_until, self.head, "topic",
        )
        self.assertEqual(first["retention"]["owner_id"], "owner-a")
        lease_expiry = max(item["expires_at_unix"] for item in first["lease"]["leases"])
        self.assertLessEqual(
            lease_expiry - int(time.time()), checkouts.OPERATION_LEASE_TTL_SECONDS
        )
        with self.assertRaisesRegex(PermissionError, "another owner"):
            checkouts.grabowski_checkout_retain(
                str(self.repo), str(self.checkout), "owner-b", "foreign retention",
                retained_until + 60, self.head, "topic",
            )

    def test_branch_lease_is_checkout_coordination_blocker(self) -> None:
        top_level, common_dir, record = checkouts._worktree_for_path(
            self.repo, self.checkout
        )
        branch_key = f"repo:{top_level}:branch:{record['branch']}"
        lease = {
            "resource_key": branch_key,
            "owner_id": "active-branch-owner",
            "purpose": "active branch work",
            "acquired_at_unix": int(time.time()) - 10,
            "updated_at_unix": int(time.time()) - 10,
            "expires_at_unix": int(time.time()) + 600,
            "metadata_sha256": "a" * 64,
            "reclaimed_from_owner": None,
        }
        with patch.object(checkouts, "_read_resource_leases", return_value=[lease]):
            coordination = checkouts._linked_checkout_coordination(
                self.checkout,
                top_level,
                common_dir,
                branch=record["branch"],
                include_processes=False,
                include_tasks=False,
                include_resources=True,
            )

        self.assertTrue(coordination["blocking"])
        self.assertEqual(1, coordination["blocking_counts"]["resource_leases"])
        self.assertEqual(branch_key, coordination["resource_leases"][0]["resource_key"])

    def test_unrelated_branch_lease_does_not_block_checkout(self) -> None:
        top_level, common_dir, record = checkouts._worktree_for_path(
            self.repo, self.checkout
        )
        lease = {
            "resource_key": f"repo:{top_level}:branch:other-topic",
            "owner_id": "other-owner",
            "purpose": "unrelated branch work",
            "acquired_at_unix": int(time.time()) - 10,
            "updated_at_unix": int(time.time()) - 10,
            "expires_at_unix": int(time.time()) + 600,
            "metadata_sha256": "b" * 64,
            "reclaimed_from_owner": None,
        }
        with patch.object(checkouts, "_read_resource_leases", return_value=[lease]):
            coordination = checkouts._linked_checkout_coordination(
                self.checkout,
                top_level,
                common_dir,
                branch=record["branch"],
                include_processes=False,
                include_tasks=False,
                include_resources=True,
            )

        self.assertFalse(coordination["blocking"])
        self.assertEqual(0, coordination["blocking_counts"]["resource_leases"])

    def test_archive_atomically_conflicts_with_branch_lease_after_clear_readback(self) -> None:
        top_level, _common_dir, record = checkouts._worktree_for_path(
            self.repo, self.checkout
        )
        branch_key = f"repo:{top_level}:branch:{record['branch']}"
        lease = checkouts.resources.acquire_resources(
            "foreign-branch-owner",
            [branch_key],
            purpose="concurrent branch work",
            ttl_seconds=600,
        )
        try:
            clear = checkouts._coordination_result([], [], [])
            with (
                patch.object(
                    checkouts, "_linked_checkout_coordination", return_value=clear
                ),
                self.assertRaisesRegex(RuntimeError, "Resource is leased"),
            ):
                self._archive()

            self.assertTrue(self.checkout.exists())
        finally:
            checkouts.resources.release_resources(
                lease["owner_id"],
                [branch_key],
            )

    def test_archive_rejects_symlinked_git_metadata(self) -> None:
        git_file = self.checkout / ".git"
        target = self.root / "gitfile-target"
        target.write_text(git_file.read_text(encoding="utf-8"), encoding="utf-8")
        git_file.unlink()
        git_file.symlink_to(target)
        with self.assertRaisesRegex(PermissionError, "Symlinked"):
            self._archive()

    def test_worktree_for_path_called_from_linked_checkout_returns_canonical_repo_identity(self) -> None:
        canonical_repo, common_dir, record = checkouts._worktree_for_path(
            self.checkout, self.checkout
        )
        self.assertEqual(self.repo.resolve(), canonical_repo)
        self.assertEqual(self._common_dir(), common_dir)
        self.assertEqual(str(self.repo.resolve()), record["repo_path"])
        self.assertTrue(record["is_linked"])

    def test_inventory_called_from_linked_checkout_uses_canonical_repo_identity(self) -> None:
        _top_level, _common_dir, records = checkouts._worktree_records(self.checkout)
        linked = next(item for item in records if item["path"] == str(self.checkout))
        self.assertEqual(linked["repo_path"], str(self.repo.resolve()))

    def test_managed_active_binding_with_effective_retention_is_consistent(self) -> None:
        self._managed_binding()
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        decision = linked["lifecycle_decision"]
        self.assertEqual(linked["lifecycle_state"], "retained")
        self.assertTrue(decision["binding_present"])
        self.assertEqual(decision["binding_phase"], "active")
        self.assertTrue(decision["binding_consistent"])
        self.assertEqual(decision["binding_drift_reasons"], [])

    def test_managed_active_binding_with_expired_retention_requires_attention(self) -> None:
        binding = self._managed_binding()
        expired = int(time.time()) - 1
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (expired, binding["checkout_key"]),
            )
            connection.execute(
                "UPDATE retention SET retention_until_unix=? WHERE checkout_key=?",
                (expired, binding["checkout_key"]),
            )
            connection.commit()
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        decision = linked["lifecycle_decision"]
        self.assertEqual(linked["lifecycle_state"], "managed_active_attention")
        self.assertTrue(decision["binding_consistent"])
        self.assertFalse(decision["retention_active"])
        self.assertFalse(linked["cleanup_candidate"])

    def test_inventory_projects_active_creation_capacity_separately_from_preservation(self) -> None:
        self._managed_binding()
        common_dir = self._common_dir()
        now = int(time.time())
        expired_present = self.root / "worktrees" / "expired-present"
        expired_present.mkdir(parents=True, exist_ok=True)
        expired_missing = self.root / "worktrees" / "expired-missing"
        present_binding = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=expired_present,
            owner_id="owner-a",
            purpose="expired present capacity fixture",
            source_kind="bureau_task",
            source_id="GRABOWSKI-OPERATOR-SURFACE-V1-T095",
            artifact_class="implementation_worktree",
            retention_until_unix=now + 3600,
            expected_head=self.head,
            expected_branch="expired-present",
        )
        missing_binding = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=expired_missing,
            owner_id="owner-a",
            purpose="expired missing capacity fixture",
            source_kind="bureau_task",
            source_id="GRABOWSKI-OPERATOR-SURFACE-V1-T095",
            artifact_class="implementation_worktree",
            retention_until_unix=now + 3600,
            expected_head=self.head,
            expected_branch="expired-missing",
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key IN (?, ?)",
                (now - 1, present_binding["checkout_key"], missing_binding["checkout_key"]),
            )
            connection.commit()

        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        capacity = inventory["active_capacity"]
        self.assertTrue(capacity["available"])
        self.assertEqual(capacity["configured_limit"], checkouts.MAX_ACTIVE_CHECKOUTS_PER_REPO)
        self.assertEqual(capacity["raw_active_rows"], 3)
        self.assertEqual(capacity["unexpired_active_rows"], 1)
        self.assertEqual(capacity["expired_active_rows"], 2)
        self.assertEqual(capacity["expired_present_active_rows"], 1)
        self.assertEqual(capacity["expired_missing_active_rows"], 1)
        self.assertEqual(capacity["expired_unobservable_active_rows"], 0)
        self.assertEqual(capacity["expired_unclassified_active_rows"], 0)
        self.assertTrue(capacity["path_classification_complete"])
        self.assertEqual(capacity["path_observations_attempted"], 2)
        self.assertEqual(capacity["unexpired_active_rows"], 1)
        self.assertEqual(capacity["retained_without_live_lease_rows"], 1)
        self.assertEqual(capacity["used"], 0)
        self.assertEqual(capacity["free"], checkouts.MAX_ACTIVE_CHECKOUTS_PER_REPO)
        self.assertFalse(capacity["saturated"])
        self.assertIn("checkout_path_reuse_authority", capacity["does_not_establish"])

    def test_completed_retained_binding_is_terminal_and_not_cleanup_candidate(self) -> None:
        binding = self._managed_binding()
        checkouts._mark_checkout_completed_retained(
            checkout_key=str(binding["checkout_key"]),
            owner_id="owner-a",
            expected_head=self.head,
            expected_branch="topic",
        )
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        self.assertEqual(linked["lifecycle_state"], "completed_retained")
        self.assertEqual(linked["lifecycle_decision"]["binding_phase"], "completed_retained")
        self.assertTrue(linked["lifecycle_decision"]["binding_consistent"])
        self.assertFalse(linked["cleanup_candidate"])

    def test_archived_binding_without_matching_archive_is_fail_closed(self) -> None:
        binding = self._managed_binding()
        checkouts._mark_checkout_archived(
            str(binding["checkout_key"]),
            "owner-a",
            int(time.time()),
            self.head,
            "topic",
        )
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        decision = linked["lifecycle_decision"]
        self.assertEqual(linked["lifecycle_state"], "managed_lifecycle_drift")
        self.assertFalse(decision["binding_consistent"])
        self.assertIn(
            "archived-binding-without-matching-open-archive",
            decision["binding_drift_reasons"],
        )
        self.assertFalse(linked["cleanup_candidate"])

    def test_matching_archived_binding_is_immediately_cleanup_candidate(self) -> None:
        self._managed_binding()
        self._archive(aged=False)
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        decision = linked["lifecycle_decision"]
        self.assertEqual(linked["lifecycle_state"], "archived_retained")
        self.assertEqual(decision["binding_phase"], "archived")
        self.assertTrue(decision["binding_consistent"])
        self.assertTrue(decision["archive_grace_elapsed"])
        self.assertEqual(decision["archive_grace_seconds"], 0)
        self.assertFalse(linked["cleanup_candidate"])

    def test_unknown_managed_phase_is_lifecycle_drift(self) -> None:
        binding = self._managed_binding()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET phase='future_phase' WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.commit()
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        self.assertEqual(linked["lifecycle_state"], "managed_lifecycle_drift")
        self.assertIn(
            "binding-phase-unsupported",
            linked["lifecycle_decision"]["binding_drift_reasons"],
        )

    def test_managed_branch_owner_and_terminal_head_drift_are_explicit(self) -> None:
        binding = self._managed_binding()
        checkouts._mark_checkout_completed_retained(
            checkout_key=str(binding["checkout_key"]),
            owner_id="owner-a",
            expected_head="b" * 40,
            expected_branch="topic",
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET owner_id='owner-b' WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.execute(
                "UPDATE lifecycle_bindings SET expected_branch='other-topic' WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.commit()
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        reasons = linked["lifecycle_decision"]["binding_drift_reasons"]
        self.assertEqual(linked["lifecycle_state"], "managed_lifecycle_drift")
        self.assertIn("binding-expected-branch-mismatch", reasons)
        self.assertIn("binding-retention-owner-mismatch", reasons)
        self.assertIn("terminal-binding-head-mismatch", reasons)
        self.assertFalse(linked["cleanup_candidate"])

    def test_worktree_status_timeout_is_unobservable_not_clean(self) -> None:
        record = {
            "path": str(self.checkout),
            "prunable": False,
        }
        with patch.object(
            checkouts,
            "_git_read",
            side_effect=subprocess.TimeoutExpired(cmd="git status", timeout=0.1),
        ):
            status = checkouts._worktree_status(
                record,
                timeout_seconds=0.1,
            )
        self.assertIsNone(status["dirty"])
        self.assertIsNone(status["returncode"])
        self.assertEqual(status["error"], "git status timed out")

    def test_strict_inventory_releases_sqlite_snapshot_before_git_probes(self) -> None:
        binding = self._managed_binding()
        original_status = checkouts._worktree_status
        committed_after_snapshot = False

        def concurrent_status(record, *, timeout_seconds):
            nonlocal committed_after_snapshot
            if not committed_after_snapshot:
                writer = checkouts._database()
                try:
                    writer.execute(
                        "UPDATE retention SET updated_at_unix=updated_at_unix+1 "
                        "WHERE checkout_key=?",
                        (binding["checkout_key"],),
                    )
                    writer.commit()
                finally:
                    writer.close()
                committed_after_snapshot = True
            return original_status(record, timeout_seconds=timeout_seconds)

        with patch.object(checkouts, "_worktree_status", side_effect=concurrent_status):
            with checkouts._strict_inventory_readonly_scope():
                inventory = checkouts.checkout_inventory(
                    self.repo,
                    include_processes=False,
                    include_tasks=False,
                    include_resources=False,
                )
        self.assertTrue(committed_after_snapshot)
        self.assertFalse(inventory["truncated"])
        self.assertEqual(inventory["observed_worktree_count"], 2)

    def test_checkout_inventory_reuses_one_checkout_metadata_connection(self) -> None:
        binding = self._managed_binding()
        original = checkouts._readonly_connection
        opened: list[Path] = []

        def counted_reader(path: Path):
            if path == self.checkout_db:
                opened.append(path)
            return original(path)

        with patch.object(checkouts, "_readonly_connection", side_effect=counted_reader):
            with checkouts._strict_inventory_readonly_scope():
                inventory = checkouts.checkout_inventory(
                    self.repo,
                    include_processes=False,
                    include_tasks=False,
                    include_resources=False,
                )
        self.assertEqual(opened, [self.checkout_db])
        self.assertEqual(inventory["observed_worktree_count"], 2)
        self.assertFalse(inventory["truncated"])
        linked = next(
            row for row in inventory["worktrees"]
            if row["path"] == str(self.checkout)
        )
        self.assertEqual(
            linked["lifecycle"]["binding"]["checkout_key"],
            binding["checkout_key"],
        )
        self.assertTrue(inventory["active_capacity"]["available"])

    def test_checkout_inventory_metadata_is_one_wal_snapshot_during_writer_commit(self) -> None:
        binding = self._managed_binding()
        key = binding["checkout_key"]
        writer = checkouts._database()
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE snapshot_reader_probe(value INTEGER)")
            writer.execute("INSERT INTO snapshot_reader_probe VALUES (1)")
            writer.commit()
            self.assertTrue(Path(str(self.checkout_db) + "-wal").is_file())
            self.assertTrue(Path(str(self.checkout_db) + "-shm").is_file())
            original = checkouts._retention_records
            old_version = writer.execute(
                "SELECT updated_at_unix FROM lifecycle_bindings WHERE checkout_key=?",
                (key,),
            ).fetchone()[0]
            writer_committed = False

            def commit_after_first_metadata_read(keys, *, connection=None):
                nonlocal writer_committed
                selected = original(keys, connection=connection)
                if not writer_committed:
                    # The retention read pinned the WAL snapshot; an authorized
                    # writer can commit independently without changing that view.
                    writer.execute(
                        "UPDATE lifecycle_bindings "
                        "SET updated_at_unix=updated_at_unix+1 WHERE checkout_key=?",
                        (key,),
                    )
                    writer.commit()
                    writer_committed = True
                return selected

            with patch.object(
                checkouts, "_retention_records",
                side_effect=commit_after_first_metadata_read,
            ):
                with checkouts._strict_inventory_readonly_scope():
                    inventory = checkouts.checkout_inventory(
                        self.repo,
                        include_processes=False,
                        include_tasks=False,
                        include_resources=False,
                    )
            self.assertTrue(writer_committed)
            current_version = writer.execute(
                "SELECT updated_at_unix FROM lifecycle_bindings WHERE checkout_key=?",
                (key,),
            ).fetchone()[0]
            self.assertEqual(current_version, old_version + 1)
            linked = next(
                row for row in inventory["worktrees"]
                if row["path"] == str(self.checkout)
            )
            self.assertEqual(
                linked["lifecycle"]["binding"]["updated_at_unix"],
                old_version,
                "metadata cannot mix pre- and post-commit WAL rows",
            )
        finally:
            writer.close()

    def test_checkout_inventory_reuses_one_lease_snapshot_for_all_worktrees(self) -> None:
        with patch.object(
            checkouts, "_read_resource_leases", return_value=[]
        ) as read_leases:
            inventory = checkouts.checkout_inventory(
                self.repo,
                include_processes=False,
                include_tasks=False,
                include_resources=True,
            )
        self.assertEqual(inventory["observed_worktree_count"], 2)
        read_leases.assert_called_once_with()

    def test_inventory_reuses_process_observation_but_effect_check_is_fresh(self) -> None:
        main_process = {"pid": 101, "cwd": str(self.repo), "command": "main"}
        topic_process = {
            "pid": 102, "cwd": str(self.checkout / "nested"), "command": "worker",
            "systemd_units": ["example.service"],
        }
        sibling_process = {
            "pid": 103, "cwd": str(self.checkout.with_name("topic-other")),
            "command": "unrelated",
        }
        late_process = {"pid": 104, "cwd": str(self.checkout), "command": "late"}

        def observe(paths):
            return [
                item for item in (main_process, topic_process, sibling_process)
                if checkouts._path_inside_any(Path(item["cwd"]), paths)
            ]

        with patch.object(checkouts, "_processes_under", side_effect=observe) as probe:
            inventory = checkouts.checkout_inventory(
                self.repo, include_tasks=False, include_resources=False,
            )
            self.assertEqual(probe.call_count, 1)
            rows = {item["path"]: item for item in inventory["worktrees"]}
            self.assertEqual(rows[str(self.repo)]["coordination"]["processes"], [main_process])
            self.assertEqual(rows[str(self.checkout)]["coordination"]["processes"], [topic_process])
            self.assertTrue(rows[str(self.checkout)]["coordination"]["blocking"])
            probe.side_effect = None
            probe.return_value = [late_process]
            fresh = checkouts._linked_checkout_coordination(
                self.checkout, self.repo, self.repo / ".git",
                include_tasks=False, include_resources=False,
            )
            self.assertEqual(fresh["processes"], [late_process])
            self.assertTrue(fresh["blocking"])
            probe.assert_called_with([self.checkout])
            # A second inventory must observe the current process set again.
            again = checkouts.checkout_inventory(
                self.repo, include_tasks=False, include_resources=False,
            )
            rows = {item["path"]: item for item in again["worktrees"]}
            self.assertEqual(rows[str(self.checkout)]["coordination"]["processes"], [late_process])
            self.assertEqual(rows[str(self.repo)]["coordination"]["processes"], [])
            self.assertEqual(probe.call_count, 3)

        with patch.object(checkouts, "_processes_under") as probe:
            checkouts.checkout_inventory(
                self.repo, include_processes=False, include_tasks=False,
                include_resources=False,
            )
            probe.assert_not_called()

    def test_bounded_inventory_does_not_probe_expired_capacity_paths(self) -> None:
        binding = self._managed_binding()
        expired = int(time.time()) - 1
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (expired, binding["checkout_key"]),
            )
            connection.commit()

        original_projection = checkouts._active_capacity_projection_from_connection

        def guarded_projection(connection, **kwargs):
            self.assertEqual(kwargs["max_path_observations"], 0)
            with patch.object(Path, "lstat", side_effect=AssertionError("capacity path probe escaped budget")):
                return original_projection(connection, **kwargs)

        with patch.object(
            checkouts,
            "_active_capacity_projection_from_connection",
            side_effect=guarded_projection,
        ):
            inventory = checkouts.checkout_inventory(
                self.repo,
                include_processes=False,
                include_tasks=False,
                include_resources=False,
                git_timeout_seconds=1.0,
                observation_budget_seconds=5.0,
                max_worktrees=1,
            )
        capacity = inventory["active_capacity"]
        self.assertTrue(capacity["available"])
        self.assertEqual(capacity["used"], 0)
        self.assertEqual(capacity["expired_active_rows"], 1)
        self.assertEqual(capacity["expired_unclassified_active_rows"], 1)
        self.assertFalse(capacity["path_classification_complete"])
        self.assertEqual(capacity["path_observations_attempted"], 0)
        self.assertIn("complete_expired_path_presence", capacity["does_not_establish"])

    def test_bounded_inventory_prioritizes_main_and_reports_omissions(self) -> None:
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
            git_timeout_seconds=1.0,
            observation_budget_seconds=5.0,
            max_worktrees=1,
        )
        self.assertTrue(inventory["truncated"])
        self.assertEqual(inventory["total_worktree_count"], 2)
        self.assertEqual(inventory["observed_worktree_count"], 1)
        self.assertEqual(inventory["omitted_worktree_count"], 1)
        self.assertTrue(inventory["worktrees"][0]["is_main"])
        contract = inventory["observation_contract"]
        self.assertTrue(contract["bounded"])
        self.assertEqual(contract["max_worktrees"], 1)
        self.assertTrue(contract["unobserved_worktrees_are_not_reported_clean"])

    def test_bounded_inventory_omits_unobservable_status(self) -> None:
        clean = {
            "returncode": 0,
            "dirty": False,
            "entry_count": 0,
            "untracked_count": 0,
            "error": None,
        }
        unknown = {
            "returncode": None,
            "dirty": None,
            "entry_count": None,
            "untracked_count": None,
            "error": "git status timed out",
        }
        with (
            patch.object(
                checkouts,
                "_worktree_status",
                side_effect=[clean, unknown],
            ),
            patch.object(
                checkouts,
                "_remote_secured_observation",
                return_value={
                    "remote_secured": False,
                    "remote_secured_refs": [],
                },
            ),
        ):
            inventory = checkouts.checkout_inventory(
                self.repo,
                include_processes=False,
                include_tasks=False,
                include_resources=False,
                git_timeout_seconds=1.0,
                observation_budget_seconds=5.0,
                max_worktrees=2,
            )
        self.assertTrue(inventory["truncated"])
        self.assertEqual(inventory["observed_worktree_count"], 1)
        self.assertEqual(inventory["omitted_worktree_count"], 1)
        self.assertTrue(all(
            item["status"]["dirty"] in {True, False}
            for item in inventory["worktrees"]
        ))
        self.assertEqual(inventory["probe_errors"][0]["stage"], "status")
        self.assertEqual(
            inventory["probe_errors"][0]["error"],
            "git status timed out",
        )

    def test_owner_handoff_preview_and_apply_converges_only_owner_drift(self) -> None:
        binding = self._completed_owner_drift()
        preview = checkouts.checkout_owner_handoff_preview(
            str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
            self.head, "topic",
        )
        self.assertEqual(["binding-retention-owner-mismatch"], preview["allowed_drift_reasons"])
        applied = checkouts.checkout_owner_handoff_apply(
            str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
            self.head, "topic", preview["snapshot_sha256"], preview["observed_at_unix"],
            preview["confirmation"],
        )
        self.assertEqual("applied", applied["status"])
        self.assertEqual("owner-b", applied["after"]["lifecycle"]["owner_id"])
        self.assertEqual("owner-b", applied["after"]["retention"]["owner_id"])
        inventory = checkouts.checkout_inventory(
            self.repo, include_processes=False, include_tasks=False, include_resources=False
        )
        linked = next(item for item in inventory["worktrees"] if item["path"] == str(self.checkout))
        self.assertNotIn(
            "binding-retention-owner-mismatch",
            linked["lifecycle_decision"]["binding_drift_reasons"],
        )
        self.assertTrue(self.checkout.is_dir())

    def test_owner_handoff_preserves_deliberately_extended_retention(self) -> None:
        binding = self._completed_owner_drift()
        extended_until = int(time.time()) + 30 * 24 * 60 * 60
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET retention_until_unix=? WHERE checkout_key=?",
                (extended_until, binding["checkout_key"]),
            )
            connection.commit()
        preview = checkouts.checkout_owner_handoff_preview(
            str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
            self.head, "topic",
        )
        applied = checkouts.checkout_owner_handoff_apply(
            str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
            self.head, "topic", preview["snapshot_sha256"], preview["observed_at_unix"],
            preview["confirmation"],
        )
        self.assertEqual(extended_until, applied["after"]["retention"]["retention_until_unix"])
        self.assertNotEqual(
            applied["after"]["lifecycle"]["retention_until_unix"],
            applied["after"]["retention"]["retention_until_unix"],
        )
        self.assertEqual(["lifecycle_owner_update"], applied["audit"]["effects"])

    def test_owner_handoff_rejects_active_binding(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET owner_id='owner-b' WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "completed-retained"):
            checkouts.checkout_owner_handoff_preview(
                str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
                self.head, "topic",
            )

    def test_owner_handoff_audit_failure_requires_readback_after_database_effect(self) -> None:
        self._completed_owner_drift()
        preview = checkouts.checkout_owner_handoff_preview(
            str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
            self.head, "topic",
        )
        with patch.object(checkouts.base, "_append_audit", side_effect=OSError("audit down")):
            with self.assertRaisesRegex(RuntimeError, "readback required"):
                checkouts.checkout_owner_handoff_apply(
                    str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
                    self.head, "topic", preview["snapshot_sha256"], preview["observed_at_unix"],
                    preview["confirmation"],
                )
        current = checkouts._lifecycle_bindings([preview["checkout"]["checkout_key"]])[
            preview["checkout"]["checkout_key"]
        ]
        retention = checkouts._retention_records([preview["checkout"]["checkout_key"]])[
            preview["checkout"]["checkout_key"]
        ]
        self.assertEqual("owner-b", current["owner_id"])
        self.assertEqual("owner-b", retention["owner_id"])

    def test_owner_handoff_rejects_arbitrary_third_owner(self) -> None:
        self._completed_owner_drift()
        with self.assertRaisesRegex(PermissionError, "current retention owner"):
            checkouts.checkout_owner_handoff_preview(
                str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-c",
                self.head, "topic",
            )

    def test_owner_handoff_rejects_reversing_to_legacy_lifecycle_owner(self) -> None:
        self._completed_owner_drift()
        with self.assertRaisesRegex(PermissionError, "current retention owner"):
            checkouts.checkout_owner_handoff_preview(
                str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-a",
                self.head, "topic",
            )

    def test_owner_handoff_rejects_dirty_checkout(self) -> None:
        self._completed_owner_drift()
        (self.checkout / "foreign.txt").write_text("foreign\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "must be clean"):
            checkouts.checkout_owner_handoff_preview(
                str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
                self.head, "topic",
            )

    def test_owner_handoff_rejects_snapshot_toctou(self) -> None:
        binding = self._completed_owner_drift()
        preview = checkouts.checkout_owner_handoff_preview(
            str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
            self.head, "topic",
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET purpose='changed', updated_at_unix=updated_at_unix+1 WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "snapshot changed"):
            checkouts.checkout_owner_handoff_apply(
                str(self.repo), str(self.checkout), "owner-a", "owner-b", "owner-b",
                self.head, "topic", preview["snapshot_sha256"], preview["observed_at_unix"],
                preview["confirmation"],
            )

    def _renamed_managed_checkout(self) -> tuple[dict[str, object], str, str]:
        binding = self._managed_binding(owner="owner-a")
        (self.checkout / "rename-proof.txt").write_text("renamed\n", encoding="utf-8")
        self._git("add", "rename-proof.txt", cwd=self.checkout)
        self._git("commit", "-m", "rename proof", cwd=self.checkout)
        new_head = self._git("rev-parse", "HEAD", cwd=self.checkout).stdout.strip()
        new_branch = "topic-v2"
        self._git("branch", "-m", new_branch, cwd=self.checkout)
        self._git("update-ref", f"refs/remotes/origin/{new_branch}", new_head)
        return binding, new_head, new_branch


    def _expired_same_lane_fixture(self) -> tuple[dict[str, object], str, str]:
        import grabowski_work_acquire as work_acquire
        import grabowski_physical_checkout as physical_checkout

        state_patch = patch.object(
            work_acquire, "_state_root", return_value=self.root / "work-lanes"
        )
        state_patch.start()
        self.patches.append(state_patch)
        parameters = {
            "source_kind": "direct-user",
            "source_id": "user-mandate:expired-same-lane-test",
            "controller_actor": "operator:test:expired-catchup",
            "repo": str(self.repo),
            "base_head": self.head,
            "branch": "topic",
            "target_path": str(self.checkout),
            "purpose": "managed lifecycle fixture",
            "retention_until_unix": int(time.time()) + 7200,
            "idempotency_key": "expired-catchup-test",
        }
        inputs = work_acquire._normalize(parameters)
        inputs.pop("_scoped_writer_argv")
        lane_id = inputs["lane_id"]
        owner = f"lane:{lane_id}"
        binding = self._managed_binding(
            owner=owner, source_kind="work_lane", source_id=lane_id
        )
        original_physical = physical_checkout.capture_physical_checkout_identity(
            str(self.checkout)
        )
        lane_record = {
            "kind": work_acquire.LANE_KIND,
            "schema_version": 1,
            "lane_id": lane_id,
            "inputs": inputs,
            "inputs_sha256": work_acquire._sha(inputs),
            "state": "ready",
            "decision": "ISOLATE_AND_EXECUTE",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "a" * 64,
                "lifecycle": {
                    "checkout_key": binding["checkout_key"],
                    "owner_id": owner,
                    "checkout_path": str(self.checkout),
                    "expected_head": self.head,
                    "expected_branch": "topic",
                    "physical_checkout": original_physical,
                },
            },
        }
        with work_acquire._lane_lock(lane_id) as path:
            work_acquire._write_state(path, lane_record)

        (self.checkout / "continued.txt").write_text("original writer work\n", encoding="utf-8")
        self._git("add", "continued.txt", cwd=self.checkout)
        self._git("commit", "-m", "original same-lane commit", cwd=self.checkout)
        current_head = self._git("rev-parse", "HEAD", cwd=self.checkout).stdout.strip()
        expired = int(time.time()) - 120
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (expired, binding["checkout_key"]),
            )
            connection.execute(
                "UPDATE retention SET expected_head=?, retention_until_unix=?, "
                "updated_at_unix=updated_at_unix+1 WHERE checkout_key=?",
                (current_head, expired, binding["checkout_key"]),
            )
            connection.commit()
        return binding, current_head, lane_id


    def _change_original_lane_physical(
        self, lane_id: str, *, change: str
    ) -> None:
        import copy
        import grabowski_work_acquire as work_acquire
        import grabowski_physical_checkout as physical_checkout

        with work_acquire._lane_lock(lane_id) as path:
            lane = work_acquire._read_state(path)
            original = copy.deepcopy(
                lane["worktree_receipt"]["lifecycle"]["physical_checkout"]
            )
            nodes = ("root", "git_dir", "common_dir")
            if change == "uniform_device":
                for node in nodes:
                    original[node]["device"] += 41
            elif change == "partial_device":
                original["root"]["device"] += 41
            elif change == "inode":
                original["root"]["inode"] += 1
            elif change == "path":
                original["root"]["path"] = str(self.root / "wrong-identity")
            else:
                raise ValueError(change)
            original["physical_identity_sha256"] = (
                physical_checkout._identity_sha256(
                    physical_checkout._identity_material(
                        root=original["root"],
                        git_dir=original["git_dir"],
                        common_dir=original["common_dir"],
                    )
                )
            )
            if "historical_witness" in original:
                original["historical_witness_sha256"] = physical_checkout._historical_witness_digest(
                    original["physical_identity_sha256"], original["historical_witness"]
                )
            lane["worktree_receipt"]["lifecycle"]["physical_checkout"] = original
            work_acquire._write_state(path, lane)

    def test_binding_preview_preserves_terminal_path_without_branch_rename(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        sentinel = {"kind": "checkout_terminal_reconciliation_preview", "status": "blocked"}
        with patch(
            "grabowski_checkout_terminal_reconciliation.preview",
            return_value=sentinel,
        ) as terminal_preview, patch.object(
            checkouts, "_binding_identity_rebind_state_for_key"
        ) as rebind_preview:
            result = checkouts.grabowski_checkout_binding_terminal_preview(
                binding["checkout_key"]
            )
        self.assertEqual(sentinel, result)
        terminal_preview.assert_called_once_with(binding["checkout_key"])
        rebind_preview.assert_not_called()

    def test_lifecycle_reservation_canonicalizes_repo_path_from_linked_worktree(self) -> None:
        binding = checkouts._reserve_checkout_lifecycle(
            repo_common_dir=self._common_dir(),
            repo_path=self.checkout,
            checkout_path=self.checkout,
            owner_id="owner-a",
            purpose="canonical repo path fixture",
            source_kind="bureau_task",
            source_id="GRABOWSKI-OPERATOR-SURFACE-V1-T095",
            artifact_class="implementation_worktree",
            retention_until_unix=int(time.time()) + 3600,
            expected_head=self.head,
            expected_branch="topic",
        )
        self.assertEqual(str(self.repo.resolve()), binding["repo_path"])

    def test_lifecycle_reservation_does_not_silently_repair_existing_repo_path_drift(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET repo_path=? WHERE checkout_key=?",
                (str(self.checkout.resolve()), binding["checkout_key"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "repo_path drift requires identity rebind"):
            checkouts._reserve_checkout_lifecycle(
                repo_common_dir=self._common_dir(),
                repo_path=self.checkout,
                checkout_path=self.checkout,
                owner_id="owner-a",
                purpose="managed lifecycle fixture",
                source_kind="bureau_task",
                source_id="GRABOWSKI-OPERATOR-SURFACE-V1-T095",
                artifact_class="implementation_worktree",
                retention_until_unix=int(time.time()) + 3600,
                expected_head=self.head,
                expected_branch="topic",
            )
        with checkouts._database() as connection:
            row = connection.execute(
                "SELECT repo_path FROM lifecycle_bindings WHERE checkout_key=?",
                (binding["checkout_key"],),
            ).fetchone()
        self.assertEqual(str(self.checkout.resolve()), row["repo_path"])

    def test_worktree_records_keep_primary_worktree_identity_from_linked_caller(self) -> None:
        _, _, records = checkouts._worktree_records(self.checkout)
        by_path = {item["path"]: item for item in records}
        primary = by_path[str(self.repo.resolve())]
        linked = by_path[str(self.checkout.resolve())]
        self.assertTrue(primary["is_main"])
        self.assertFalse(primary["is_linked"])
        self.assertFalse(linked["is_main"])
        self.assertTrue(linked["is_linked"])
        self.assertEqual(str(self.repo.resolve()), linked["repo_path"])

    def test_binding_identity_rebind_preview_and_apply_canonicalizes_repo_path(self) -> None:
        binding = self._repo_path_drift_managed_checkout()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        self.assertEqual("repo_path_canonicalization", preview["rebind_mode"])
        self.assertEqual(
            ["binding-repo-path-mismatch"], preview["allowed_drift_reasons"]
        )
        self.assertEqual(str(self.repo.resolve()), preview["checkout"]["repo_path"])
        self.assertEqual(str(self.repo.resolve()), preview["target_identity"]["repo_path"])
        self.assertEqual(self.head, preview["target_identity"]["expected_head"])
        self.assertEqual("topic", preview["target_identity"]["expected_branch"])

        applied = checkouts.grabowski_checkout_binding_identity_rebind_apply(
            binding["checkout_key"],
            "owner-a",
            preview["snapshot_sha256"],
            preview["observed_at_unix"],
            preview["confirmation"],
        )
        self.assertEqual("applied", applied["status"])
        self.assertEqual("repo_path_canonicalization", applied["rebind_mode"])
        for row in (applied["after"]["lifecycle"], applied["after"]["retention"]):
            self.assertEqual(str(self.repo.resolve()), row["repo_path"])
            self.assertEqual("owner-a", row["owner_id"])
            self.assertEqual(self.head, row["expected_head"])
            self.assertEqual("topic", row["expected_branch"])
        self.assertEqual("active", applied["after"]["lifecycle"]["phase"])
        self.assertEqual(
            ["lifecycle_repo_path_update"],
            applied["audit"]["effects"],
        )
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(
            item for item in inventory["worktrees"] if item["path"] == str(self.checkout)
        )
        self.assertTrue(linked["lifecycle_decision"]["binding_consistent"])
        self.assertEqual([], linked["lifecycle_decision"]["binding_drift_reasons"])

    def test_binding_identity_rebind_retention_only_audit_preserves_both_path_preimages(self) -> None:
        binding = self._retention_repo_path_drift_managed_checkout()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        self.assertEqual("repo_path_canonicalization", preview["rebind_mode"])
        self.assertEqual(
            ["retention-repo-path-mismatch"], preview["allowed_drift_reasons"]
        )
        applied = checkouts.grabowski_checkout_binding_identity_rebind_apply(
            binding["checkout_key"],
            "owner-a",
            preview["snapshot_sha256"],
            preview["observed_at_unix"],
            preview["confirmation"],
        )
        audit = applied["audit"]
        canonical = str(self.repo.resolve())
        linked = str(self.checkout.resolve())
        self.assertEqual(["retention_repo_path_update"], audit["effects"])
        self.assertEqual(linked, audit["before_repo_path"])
        self.assertEqual(canonical, audit["after_repo_path"])
        self.assertEqual(canonical, audit["before_lifecycle_repo_path"])
        self.assertEqual(canonical, audit["after_lifecycle_repo_path"])
        self.assertEqual(linked, audit["before_retention_repo_path"])
        self.assertEqual(canonical, audit["after_retention_repo_path"])

    def test_binding_identity_rebind_ignores_cleaned_historical_archive(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        self._publish_remote()
        archived = checkouts.grabowski_checkout_archive(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            "historical archive fixture",
            int(time.time()) + 3600,
            self.head,
            "topic",
        )
        archive = archived["archive"]
        now = int(time.time())
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE archives SET cleaned_at_unix=? WHERE archive_id=?",
                (now, archive["archive_id"]),
            )
            connection.execute(
                """
                UPDATE lifecycle_bindings
                SET phase='active', repo_path=?, terminal_at_unix=NULL, archived_at_unix=NULL
                WHERE checkout_key=?
                """,
                (str(self.checkout.resolve()), binding["checkout_key"]),
            )
            connection.commit()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        self.assertEqual("repo_path_canonicalization", preview["rebind_mode"])
        self.assertEqual(
            ["binding-repo-path-mismatch"], preview["allowed_drift_reasons"]
        )

    def test_binding_identity_rebind_rejects_current_open_archive(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        self._publish_remote()
        checkouts.grabowski_checkout_archive(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            "open archive fixture",
            int(time.time()) + 3600,
            self.head,
            "topic",
        )
        with checkouts._database() as connection:
            connection.execute(
                """
                UPDATE lifecycle_bindings
                SET phase='active', repo_path=?, terminal_at_unix=NULL, archived_at_unix=NULL
                WHERE checkout_key=?
                """,
                (str(self.checkout.resolve()), binding["checkout_key"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "unavailable after archive creation"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_rejects_repo_path_plus_branch_drift(self) -> None:
        binding = self._repo_path_drift_managed_checkout()
        self._git("branch", "-m", "topic-v2", cwd=self.checkout)
        with self.assertRaisesRegex(RuntimeError, "supported identity drift mode"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_rejects_repo_path_from_other_common_dir(self) -> None:
        binding = self._repo_path_drift_managed_checkout()
        foreign = self.root / "foreign-repo"
        foreign.mkdir()
        subprocess.run(
            ["git", "-C", str(foreign), "init", "-b", "main"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET repo_path=? WHERE checkout_key=?",
                (str(foreign), binding["checkout_key"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "another Git common-dir"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_rejects_dirty_repo_path_drift(self) -> None:
        binding = self._repo_path_drift_managed_checkout()
        (self.checkout / "dirty-repo-path.txt").write_text("dirty\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "must be clean"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_preview_and_apply_converges_branch_rename(self) -> None:
        binding, new_head, new_branch = self._renamed_managed_checkout()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        self.assertEqual(
            [
                "binding-expected-branch-mismatch",
                "retention-expected-branch-mismatch",
            ],
            preview["allowed_drift_reasons"],
        )
        self.assertTrue(preview["remote"]["remote_secured"])
        self.assertEqual(
            {
                "recorded_head": self.head,
                "current_head": new_head,
                "recorded_head_is_ancestor": True,
            },
            preview["head_lineage"],
        )
        self.assertEqual("topic", preview["lifecycle"]["expected_branch"])
        self.assertEqual(self.head, preview["lifecycle"]["expected_head"])

        applied = checkouts.grabowski_checkout_binding_identity_rebind_apply(
            binding["checkout_key"],
            "owner-a",
            preview["snapshot_sha256"],
            preview["observed_at_unix"],
            preview["confirmation"],
        )
        self.assertEqual("applied", applied["status"])
        for row in (applied["after"]["lifecycle"], applied["after"]["retention"]):
            self.assertEqual("owner-a", row["owner_id"])
            self.assertEqual(new_head, row["expected_head"])
            self.assertEqual(new_branch, row["expected_branch"])
        self.assertEqual(
            [
                "lifecycle_expected_identity_update",
                "retention_expected_identity_update",
            ],
            applied["audit"]["effects"],
        )
        inventory = checkouts.checkout_inventory(
            self.repo,
            include_processes=False,
            include_tasks=False,
            include_resources=False,
        )
        linked = next(
            item for item in inventory["worktrees"] if item["path"] == str(self.checkout)
        )
        self.assertTrue(linked["lifecycle_decision"]["binding_consistent"])
        self.assertEqual([], linked["lifecycle_decision"]["binding_drift_reasons"])

        archived = checkouts.grabowski_checkout_archive(
            str(self.repo),
            str(self.checkout),
            "owner-a",
            "archive after branch identity rebind",
            int(time.time()) + 3600,
            new_head,
            new_branch,
        )
        self.assertEqual(binding["checkout_key"], archived["archive"]["checkout_key"])


    def test_expired_same_lane_recovery_preserves_local_commit_and_owner(self) -> None:
        binding, head, lane_id = self._expired_same_lane_fixture()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        self.assertEqual("expired_same_lane_lifecycle_catchup", preview["rebind_mode"])
        self.assertEqual(["binding-retention-head-mismatch"], preview["allowed_drift_reasons"])
        self.assertFalse(preview["remote"]["remote_secured"])
        self.assertEqual(lane_id, preview["expired_lane_recovery"]["lane_id"])
        applied = checkouts.grabowski_checkout_binding_identity_rebind_apply(
            binding["checkout_key"],
            f"lane:{lane_id}",
            preview["snapshot_sha256"],
            preview["observed_at_unix"],
            preview["confirmation"],
        )
        self.assertEqual("applied", applied["status"])
        self.assertTrue(applied["lease_release"]["preserved_original_lane_leases"])
        for row in applied["after"].values():
            self.assertEqual(head, row["expected_head"])
            self.assertEqual(f"lane:{lane_id}", row["owner_id"])
            self.assertGreater(row["retention_until_unix"], time.time() + 3600)
        self.assertEqual(head, self._git("rev-parse", "HEAD", cwd=self.checkout).stdout.strip())
        self.assertEqual("", self._git("status", "--porcelain", cwd=self.checkout).stdout)
        for key in preview["expired_lane_recovery"]["resource_keys"]:
            self.assertEqual(f"lane:{lane_id}", checkouts.resources.inspect_resource(key)["owner_id"])


    def test_expired_same_lane_recovery_accepts_witnessed_device_renumber(self) -> None:
        import grabowski_physical_checkout as physical_checkout
        import grabowski_work_acquire as work_acquire

        binding, head, lane_id = self._expired_same_lane_fixture()
        witness = {
            "filesystem_uuid": "1" * 32,
            "handle_type": 77,
            "file_handle": "0123456789abcdef",
        }
        witness_patch = patch.object(
            physical_checkout, "_stable_btrfs_witness", return_value=witness
        )
        witness_patch.start()
        self.patches.append(witness_patch)
        with work_acquire._lane_lock(lane_id) as path:
            lane = work_acquire._read_state(path)
            lane["worktree_receipt"]["lifecycle"]["physical_checkout"] = (
                physical_checkout.capture_physical_checkout_identity(
                    self.checkout, include_stable_witness=True
                )
            )
            work_acquire._write_state(path, lane)
        self._change_original_lane_physical(lane_id, change="uniform_device")
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        evidence = preview["expired_lane_recovery"]
        self.assertEqual("uniform_device_renumber", evidence["physical_identity_transition"])
        self.assertNotEqual(
            evidence["physical_identity_sha256"],
            evidence["original_physical_identity_sha256"],
        )
        applied = checkouts.grabowski_checkout_binding_identity_rebind_apply(
            binding["checkout_key"], f"lane:{lane_id}",
            preview["snapshot_sha256"], preview["observed_at_unix"],
            preview["confirmation"],
        )
        self.assertEqual(head, applied["after"]["lifecycle"]["expected_head"])
        self.assertEqual("uniform_device_renumber", applied["audit"]["physical_identity_transition"])

    def test_expired_same_lane_recovery_rejects_unwitnessed_device_renumber(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        self._change_original_lane_physical(lane_id, change="uniform_device")
        with self.assertRaisesRegex(RuntimeError, "physical checkout identity drifted"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(binding["checkout_key"])

    def test_expired_same_lane_recovery_rejects_partial_device_renumber(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        self._change_original_lane_physical(lane_id, change="partial_device")
        with self.assertRaisesRegex(RuntimeError, "physical checkout identity drifted"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(binding["checkout_key"])

    def test_expired_same_lane_recovery_rejects_inode_drift(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        self._change_original_lane_physical(lane_id, change="inode")
        with self.assertRaisesRegex(RuntimeError, "physical checkout identity drifted"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(binding["checkout_key"])

    def test_expired_same_lane_recovery_rejects_path_drift(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        self._change_original_lane_physical(lane_id, change="path")
        with self.assertRaisesRegex(RuntimeError, "physical checkout identity drifted"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(binding["checkout_key"])

    def test_expired_same_lane_recovery_rejects_open_operation_fence(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        with patch.object(
            checkouts, "_active_checkout_operation_uncertainties",
            return_value=[{"fence_id": "protected-unknown-effect"}],
        ):
            with self.assertRaisesRegex(RuntimeError, "unresolved checkout-effect fences"):
                checkouts.grabowski_checkout_binding_identity_rebind_preview(
                    binding["checkout_key"]
                )

    def test_expired_same_lane_recovery_compensates_precommit_lease_on_cas_drift(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        acquire = checkouts.resources.acquire_resources

        def acquire_then_drift(*args, **kwargs):
            result = acquire(*args, **kwargs)
            with checkouts._database() as connection:
                connection.execute(
                    "UPDATE lifecycle_bindings SET updated_at_unix=updated_at_unix+1 "
                    "WHERE checkout_key=?", (binding["checkout_key"],)
                )
                connection.commit()
            return result

        with patch.object(
            checkouts.resources, "acquire_resources", side_effect=acquire_then_drift
        ):
            with self.assertRaisesRegex(RuntimeError, "snapshot changed"):
                checkouts.grabowski_checkout_binding_identity_rebind_apply(
                    binding["checkout_key"], f"lane:{lane_id}",
                    preview["snapshot_sha256"], preview["observed_at_unix"],
                    preview["confirmation"],
                )
        for key in preview["expired_lane_recovery"]["resource_keys"]:
            self.assertIsNone(checkouts.resources.inspect_resource(key))
        lifecycle = checkouts._strict_lifecycle_binding(binding["checkout_key"])
        self.assertEqual(self.head, lifecycle["expected_head"])

    def test_expired_same_lane_recovery_preserves_leases_on_postcommit_audit_loss(self) -> None:
        binding, head, lane_id = self._expired_same_lane_fixture()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        with patch.object(
            checkouts.base, "_append_audit", side_effect=RuntimeError("audit unavailable")
        ):
            with self.assertRaisesRegex(RuntimeError, "committed without audit"):
                checkouts.grabowski_checkout_binding_identity_rebind_apply(
                    binding["checkout_key"], f"lane:{lane_id}",
                    preview["snapshot_sha256"], preview["observed_at_unix"],
                    preview["confirmation"],
                )
        after = checkouts._strict_lifecycle_binding(binding["checkout_key"])
        self.assertEqual(head, after["expected_head"])
        self.assertEqual(f"lane:{lane_id}", after["owner_id"])
        for key in preview["expired_lane_recovery"]["resource_keys"]:
            self.assertEqual(
                f"lane:{lane_id}",
                checkouts.resources.inspect_resource(key)["owner_id"],
            )

    def test_expired_same_lane_recovery_rejects_dirty_checkout(self) -> None:
        binding, _, _ = self._expired_same_lane_fixture()
        (self.checkout / "uncommitted.txt").write_text("dirty\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "clean"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_expired_same_lane_recovery_rejects_unknown_effect(self) -> None:
        import grabowski_work_acquire as work_acquire
        binding, _, lane_id = self._expired_same_lane_fixture()
        with work_acquire._lane_lock(lane_id) as path:
            record = work_acquire._read_state(path)
            work_acquire._write_state(
                path, {**record, "state": "outcome_unknown", "decision": "HARD_BLOCK"}
            )
        with self.assertRaisesRegex(RuntimeError, "active source-lane authority"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_expired_same_lane_recovery_rejects_foreign_owner(self) -> None:
        binding, _, _ = self._expired_same_lane_fixture()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET owner_id='lane:ffffffffffffffffffffffffffffffff' "
                "WHERE checkout_key=?", (binding["checkout_key"],)
            )
            connection.commit()
        with self.assertRaisesRegex(PermissionError, "one unchanged owner"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_expired_same_lane_recovery_rejects_unrelated_head(self) -> None:
        binding, _, _ = self._expired_same_lane_fixture()
        tree = self._git("rev-parse", "HEAD^{tree}", cwd=self.checkout).stdout.strip()
        unrelated = self._git(
            "commit-tree", tree, "-m", "unrelated", cwd=self.checkout
        ).stdout.strip()
        self._git("reset", "--hard", unrelated, cwd=self.checkout)
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET expected_head=? WHERE checkout_key=?",
                (unrelated, binding["checkout_key"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "descend from recorded head"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_expired_same_lane_recovery_rejects_foreign_active_lease(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        key = checkouts.resources.normalize_resource_key(f"path:{self.checkout}")
        checkouts.resources.acquire_resources(
            "foreign-test-owner", [key], purpose="active foreign writer", ttl_seconds=3600
        )
        with self.assertRaisesRegex(RuntimeError, "coordinated by active work"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )
        self.assertEqual("foreign-test-owner", checkouts.resources.inspect_resource(key)["owner_id"])

    def test_expired_same_lane_recovery_rejects_cas_drift_before_apply(self) -> None:
        binding, _, lane_id = self._expired_same_lane_fixture()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET updated_at_unix=updated_at_unix+1 "
                "WHERE checkout_key=?", (binding["checkout_key"],)
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "snapshot changed"):
            checkouts.grabowski_checkout_binding_identity_rebind_apply(
                binding["checkout_key"], f"lane:{lane_id}",
                preview["snapshot_sha256"], preview["observed_at_unix"],
                preview["confirmation"],
            )

    def test_binding_identity_rebind_converges_lifecycle_when_retention_is_current(self) -> None:
        binding, new_head, new_branch = self._renamed_managed_checkout()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET expected_head=?, expected_branch=?, updated_at_unix=updated_at_unix+1 "
                "WHERE checkout_key=?",
                (new_head, new_branch, binding["checkout_key"]),
            )
            connection.commit()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        self.assertEqual("lifecycle_catchup", preview["rebind_mode"])
        self.assertEqual(
            [
                "binding-expected-branch-mismatch",
                "binding-retention-head-mismatch",
            ],
            preview["allowed_drift_reasons"],
        )
        retention_updated_at = preview["retention"]["updated_at_unix"]
        applied = checkouts.grabowski_checkout_binding_identity_rebind_apply(
            binding["checkout_key"],
            "owner-a",
            preview["snapshot_sha256"],
            preview["observed_at_unix"],
            preview["confirmation"],
        )
        self.assertEqual("applied", applied["status"])
        self.assertEqual(new_head, applied["after"]["lifecycle"]["expected_head"])
        self.assertEqual(new_branch, applied["after"]["lifecycle"]["expected_branch"])
        self.assertEqual(new_head, applied["after"]["retention"]["expected_head"])
        self.assertEqual(new_branch, applied["after"]["retention"]["expected_branch"])
        self.assertEqual(
            retention_updated_at, applied["after"]["retention"]["updated_at_unix"]
        )
        self.assertEqual(
            ["lifecycle_expected_identity_update"],
            applied["audit"]["effects"],
        )

    def test_binding_identity_rebind_rejects_unrelated_lifecycle_catchup(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        tree = self._git("rev-parse", "HEAD^{tree}", cwd=self.checkout).stdout.strip()
        unrelated_head = self._git(
            "commit-tree", tree, "-m", "unrelated catchup", cwd=self.checkout
        ).stdout.strip()
        new_branch = "topic-v2"
        self._git(
            "update-ref", f"refs/heads/{new_branch}", unrelated_head, cwd=self.checkout
        )
        self._git("checkout", new_branch, cwd=self.checkout)
        self._git(
            "update-ref",
            f"refs/remotes/origin/{new_branch}",
            unrelated_head,
            cwd=self.checkout,
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET expected_head=?, expected_branch=?, updated_at_unix=updated_at_unix+1 "
                "WHERE checkout_key=?",
                (unrelated_head, new_branch, binding["checkout_key"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "descend from recorded head"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_rejects_dirty_checkout(self) -> None:
        binding, _, _ = self._renamed_managed_checkout()
        (self.checkout / "dirty.txt").write_text("dirty\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "must be clean"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_rejects_foreign_owner_or_other_drift(self) -> None:
        binding, new_head, new_branch = self._renamed_managed_checkout()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET owner_id='owner-b' WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.commit()
        with self.assertRaisesRegex(PermissionError, "one unchanged owner"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_rejects_unrelated_remote_secured_head(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        tree = self._git(
            "rev-parse", "HEAD^{tree}", cwd=self.checkout
        ).stdout.strip()
        unrelated_head = self._git(
            "commit-tree", tree, "-m", "unrelated head", cwd=self.checkout
        ).stdout.strip()
        new_branch = "topic-v2"
        self._git(
            "update-ref", f"refs/heads/{new_branch}", unrelated_head, cwd=self.checkout
        )
        self._git("checkout", new_branch, cwd=self.checkout)
        self._git(
            "update-ref",
            f"refs/remotes/origin/{new_branch}",
            unrelated_head,
            cwd=self.checkout,
        )
        with self.assertRaisesRegex(RuntimeError, "descend from recorded head"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_requires_remote_secured_head(self) -> None:
        binding = self._managed_binding(owner="owner-a")
        new_branch = "topic-v2"
        self._git("branch", "-m", new_branch, cwd=self.checkout)
        with self.assertRaisesRegex(RuntimeError, "remote-secured"):
            checkouts.grabowski_checkout_binding_identity_rebind_preview(
                binding["checkout_key"]
            )

    def test_binding_identity_rebind_rejects_snapshot_toctou(self) -> None:
        binding, _, _ = self._renamed_managed_checkout()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET purpose='changed', updated_at_unix=updated_at_unix+1 WHERE checkout_key=?",
                (binding["checkout_key"],),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "snapshot changed"):
            checkouts.grabowski_checkout_binding_identity_rebind_apply(
                binding["checkout_key"],
                "owner-a",
                preview["snapshot_sha256"],
                preview["observed_at_unix"],
                preview["confirmation"],
                )

    def test_binding_identity_rebind_audit_failure_requires_readback(self) -> None:
        binding, new_head, new_branch = self._renamed_managed_checkout()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        with patch.object(checkouts.base, "_append_audit", side_effect=OSError("audit down")):
            with self.assertRaisesRegex(RuntimeError, "readback required"):
                checkouts.grabowski_checkout_binding_identity_rebind_apply(
                    binding["checkout_key"],
                    "owner-a",
                    preview["snapshot_sha256"],
                    preview["observed_at_unix"],
                    preview["confirmation"],
                        )
        checkout_key = preview["checkout"]["checkout_key"]
        lifecycle = checkouts._lifecycle_bindings([checkout_key])[checkout_key]
        retention = checkouts._retention_records([checkout_key])[checkout_key]
        self.assertEqual(new_branch, lifecycle["expected_branch"])
        self.assertEqual(new_head, lifecycle["expected_head"])
        self.assertEqual(new_branch, retention["expected_branch"])
        self.assertEqual(new_head, retention["expected_head"])

    def test_binding_identity_rebind_rechecks_retention_expiry_at_apply_time(self) -> None:
        binding, _, _ = self._renamed_managed_checkout()
        preview = checkouts.grabowski_checkout_binding_identity_rebind_preview(
            binding["checkout_key"]
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET retention_until_unix=? WHERE checkout_key=?",
                (preview["observed_at_unix"], binding["checkout_key"]),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "retention expired"):
            checkouts.grabowski_checkout_binding_identity_rebind_apply(
                binding["checkout_key"],
                "owner-a",
                preview["snapshot_sha256"],
                preview["observed_at_unix"],
                preview["confirmation"],
            )
        lifecycle = checkouts._lifecycle_bindings([binding["checkout_key"]])[
            binding["checkout_key"]
        ]
        self.assertEqual("topic", lifecycle["expected_branch"])
        self.assertEqual(self.head, lifecycle["expected_head"])

    def test_lifecycle_source_has_no_forced_filesystem_deletion(self) -> None:
        source = (SRC / "grabowski_checkouts.py").read_text(encoding="utf-8")
        self.assertNotIn("shutil.rmtree", source)
        self.assertNotIn("rm -rf", source)
        self.assertNotIn('"worktree", "remove", "--force"', source)
        self.assertNotIn('"worktree", "remove", "-f"', source)


    def _archive_uncertainty_fixture(
        self,
    ) -> tuple[dict[str, object], dict[str, object]]:
        result = self._archive(aged=False)
        archive = result["archive"]
        manifest = result["manifest"]
        assert isinstance(archive, dict)
        assert isinstance(manifest, dict)
        refs = manifest["recovery_refs"]
        assert isinstance(refs, list)
        fence = {
            "evidence": {
                "repo": archive["repo_path"],
                "git_common_dir": archive["repo_common_dir"],
                "checkout_path": archive["checkout_path"],
                "checkout_key": archive["checkout_key"],
                "owner_id": archive["owner_id"],
                "archive_id": archive["archive_id"],
                "expected_head": archive["head"],
                "expected_branch": archive["branch"],
                "planned_recovery_refs": [
                    {"ref": item["ref"], "target": item["target"]}
                    for item in refs
                    if isinstance(item, dict)
                ],
            }
        }
        return result, fence

    def test_archive_uncertainty_rejects_mismatched_manifest_contents(self) -> None:
        result, fence = self._archive_uncertainty_fixture()
        self.assertEqual(
            checkouts._archive_uncertainty_readback(fence)["state"],
            "confirmed_success",
        )
        archive = result["archive"]
        assert isinstance(archive, dict)
        manifest_path = Path(str(archive["manifest_path"]))
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        payload["owner_id"] = "different-owner"
        manifest_path.write_text(
            json.dumps(payload, sort_keys=True),
            encoding="utf-8",
        )
        readback = checkouts._archive_uncertainty_readback(fence)
        self.assertEqual(readback["state"], "still_fenced")
        self.assertEqual(readback["reason"], "archive-readback-mismatch")

    def test_strict_lifecycle_binding_propagates_operational_failure(self) -> None:
        class FailingConnection:
            closed = False

            def execute(self, *_args, **_kwargs):
                raise sqlite3.OperationalError("database is locked")

            def close(self):
                self.closed = True

        connection = FailingConnection()
        with patch.object(
            checkouts,
            "_readonly_connection",
            return_value=connection,
        ):
            with self.assertRaisesRegex(
                sqlite3.OperationalError,
                "database is locked",
            ):
                checkouts._strict_lifecycle_binding("checkout-key")
        self.assertTrue(connection.closed)

    def test_archive_uncertainty_propagates_strict_lifecycle_failure(self) -> None:
        _result, fence = self._archive_uncertainty_fixture()
        with patch.object(
            checkouts,
            "_strict_lifecycle_binding",
            side_effect=sqlite3.OperationalError("database is locked"),
        ):
            with self.assertRaisesRegex(
                sqlite3.OperationalError,
                "database is locked",
            ):
                checkouts._archive_uncertainty_readback(fence)

    def test_public_checkout_summary_wal_and_orphaned_shm_are_unavailable_without_writes(self) -> None:
        import grabowski_read_surface as read_surface

        context = {
            "repository": str(self.repo),
            "exists": True,
            "canonical_checkout": str(self.repo),
            "canonical_matches_runtime": True,
            "worktrees": [],
            "runtime_matching_worktrees": [],
        }
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / "source.sqlite3"
            keeper = sqlite3.connect(source)
            try:
                self.assertEqual(
                    "wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                )
                keeper.execute("PRAGMA wal_autocheckpoint=0")
                keeper.execute("CREATE TABLE proof(value INTEGER)")
                keeper.execute("INSERT INTO proof VALUES (42)")
                keeper.commit()
                wal = Path(str(source) + "-wal")
                self.assertGreater(wal.stat().st_size, 32)
                target = directory / "target.sqlite3"
                shutil.copyfile(source, target)
                shutil.copyfile(wal, Path(str(target) + "-wal"))
                for scenario in ("wal_without_shm", "orphaned_shm"):
                    with self.subTest(scenario=scenario):
                        if scenario == "orphaned_shm":
                            Path(str(target) + "-wal").unlink()
                            Path(str(target) + "-shm").write_bytes(b"orphaned-shm-marker")
                        before = {
                            item.name: item.read_bytes()
                            for item in directory.iterdir()
                            if item.name.startswith("target.sqlite3")
                        }
                        with (
                            patch.object(checkouts, "CHECKOUT_DB", target),
                            patch.object(
                                read_surface.base,
                                "_deployment_metadata",
                                return_value={"repo_head": self.head},
                            ),
                            patch.object(
                                read_surface.runtime_extensions,
                                "_worktree_context",
                                return_value=context,
                            ),
                        ):
                            observed = read_surface.grabowski_checkout_summary(
                                view="minimal", limit=5
                            )
                        self.assertIs(observed["active_capacity"]["available"], False)
                        self.assertEqual(
                            observed["active_capacity"]["error_type"], "RuntimeError"
                        )
                        after = {
                            item.name: item.read_bytes()
                            for item in directory.iterdir()
                            if item.name.startswith("target.sqlite3")
                        }
                        self.assertEqual(before, after)
            finally:
                keeper.close()

    def test_checkout_database_initializer_exception_closes_wal_with_live_traceback(self) -> None:
        # Setup can fail after sqlite3.connect() has opened the WAL.
        # The caller cannot use closing(_database()) when _database() raises.
        warm = checkouts._database()
        warm.close()
        wal = Path(str(self.checkout_db) + "-wal")
        shm = Path(str(self.checkout_db) + "-shm")
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())
        retained_traceback = None
        with patch.object(
            checkouts.os, "chmod",
            side_effect=PermissionError("synthetic checkout initialization failure"),
        ):
            try:
                checkouts._database()
            except PermissionError as exc:
                self.assertIn("synthetic checkout initialization failure", str(exc))
                retained_traceback = exc.__traceback__
            else:
                self.fail("injected SQLite initializer failure must propagate")
        self.assertIsNotNone(retained_traceback)
        self.assertFalse(wal.exists(), "initializer must close WAL despite live traceback")
        self.assertFalse(shm.exists(), "initializer must close SHM despite live traceback")
        with checkouts._strict_inventory_readonly_scope():
            reader = checkouts._readonly_connection(self.checkout_db)
            self.assertIsNotNone(reader)
            self.assertEqual(
                0, reader.execute("SELECT COUNT(*) FROM lifecycle_bindings").fetchone()[0]
            )

    def test_checkout_writer_exception_closes_wal_with_live_traceback(self) -> None:
        warm = checkouts._database()
        warm.close()
        wal = Path(str(self.checkout_db) + "-wal")
        shm = Path(str(self.checkout_db) + "-shm")
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())

        retained_traceback = None
        with patch.object(
            checkouts, "_active_creation_count",
            side_effect=RuntimeError("synthetic checkout writer exception"),
        ):
            try:
                checkouts._reserve_checkout_lifecycle(
                    repo_common_dir=checkouts._git_common_dir(self.repo),
                    repo_path=self.repo,
                    checkout_path=self.checkout,
                    owner_id="owner-a",
                    purpose="exception closure regression",
                    source_kind="work_lane",
                    source_id="test-lane",
                    artifact_class="implementation-worktree",
                    retention_until_unix=int(time.time()) + 3600,
                    expected_head=self.head,
                    expected_branch="topic",
                )
            except RuntimeError as exc:
                self.assertIn("synthetic checkout writer exception", str(exc))
                retained_traceback = exc.__traceback__
            else:
                self.fail("injected checkout writer error must propagate")
        self.assertIsNotNone(retained_traceback)
        # A referenced traceback keeps the writer frame alive. A committed or
        # rolled-back SQLite context manager alone does not close its handle.
        self.assertFalse(wal.exists(), "writer must close WAL despite live traceback")
        self.assertFalse(shm.exists(), "writer must close SHM despite live traceback")
        with checkouts._strict_inventory_readonly_scope():
            reader = checkouts._readonly_connection(self.checkout_db)
            self.assertIsNotNone(reader)
            self.assertEqual(
                0, reader.execute("SELECT COUNT(*) FROM lifecycle_bindings").fetchone()[0]
            )

    def test_checkout_writer_contexts_close_across_modules(self) -> None:
        import ast

        minimum_closed = {
            "grabowski_checkouts.py": 19,
            "grabowski_agent_workspace.py": 1,
            "grabowski_checkout_identity.py": 4,
            "grabowski_checkout_terminal_reconciliation.py": 1,
            "grabowski_self_deploy.py": 1,
        }
        source_root = Path(__file__).resolve().parents[1] / "src"

        def is_checkout_database_call(node: ast.AST, module: str) -> bool:
            if not isinstance(node, ast.Call) or node.args or node.keywords:
                return False
            callee = node.func
            if module == "grabowski_checkouts.py":
                return isinstance(callee, ast.Name) and callee.id == "_database"
            if not isinstance(callee, ast.Attribute) or callee.attr != "_database":
                return False
            if module == "grabowski_checkout_identity.py":
                owner = callee.value
                return (
                    isinstance(owner, ast.Call)
                    and isinstance(owner.func, ast.Name)
                    and owner.func.id == "_checkouts"
                    and not owner.args
                    and not owner.keywords
                )
            return isinstance(callee.value, ast.Name) and callee.value.id == "checkouts"

        for module, minimum in minimum_closed.items():
            with self.subTest(module=module):
                parsed = ast.parse((source_root / module).read_text(encoding="utf-8"))
                unsafe_lines: list[int] = []
                closed = 0
                for scope in ast.walk(parsed):
                    if not isinstance(scope, (ast.With, ast.AsyncWith)):
                        continue
                    for item in scope.items:
                        expr = item.context_expr
                        if is_checkout_database_call(expr, module):
                            unsafe_lines.append(expr.lineno)
                        if (
                            isinstance(expr, ast.Call)
                            and isinstance(expr.func, ast.Name)
                            and expr.func.id == "closing"
                            and len(expr.args) == 1
                            and is_checkout_database_call(expr.args[0], module)
                        ):
                            closed += 1
                self.assertEqual(
                    [], unsafe_lines,
                    "SQLite transaction contexts do not close checkout connections",
                )
                self.assertGreaterEqual(
                    closed, minimum, "expected explicit checkout writer closures disappeared"
                )

    def test_public_checkout_summary_quiescent_store_still_reports_capacity(self) -> None:
        import grabowski_read_surface as read_surface

        connection = checkouts._database()
        connection.close()
        self.assertFalse(Path(str(self.checkout_db) + "-wal").exists())
        context = {
            "repository": str(self.repo),
            "exists": True,
            "canonical_checkout": str(self.repo),
            "canonical_matches_runtime": True,
            "worktrees": [],
            "runtime_matching_worktrees": [],
        }
        with (
            patch.object(
                read_surface.base, "_deployment_metadata",
                return_value={"repo_head": self.head},
            ),
            patch.object(
                read_surface.runtime_extensions, "_worktree_context",
                return_value=context,
            ),
        ):
            observed = read_surface.grabowski_checkout_summary(view="minimal", limit=5)
        self.assertIs(observed["active_capacity"]["available"], True)
        self.assertEqual(observed["active_capacity"]["used"], 0)

    def test_checkout_previews_require_mutation_gate_before_sqlite_observation(self) -> None:
        # Even a denied preview must not open SQLite: mode=ro can create SHM.
        with (
            patch.object(
                checkouts.operator, "_require_operator_mutation",
                side_effect=PermissionError("resource mutation denied"),
            ) as gate,
            patch.object(
                checkouts, "_readonly_connection",
                side_effect=AssertionError("SQLite observation must not occur"),
            ) as reader,
        ):
            with self.assertRaisesRegex(PermissionError, "resource mutation denied"):
                checkouts.grabowski_checkout_binding_terminal_preview("a" * 64)
            with self.assertRaisesRegex(PermissionError, "resource mutation denied"):
                checkouts.grabowski_checkout_binding_identity_rebind_preview("a" * 64)
            with self.assertRaisesRegex(PermissionError, "resource mutation denied"):
                checkouts.checkout_owner_handoff_preview(
                    str(self.repo), str(self.checkout),
                    "owner-a", "owner-b", "owner-b", self.head, "topic",
                )
        self.assertEqual(gate.call_count, 3)
        for call in gate.call_args_list:
            self.assertEqual(call.args, ("resource_lease",))
        reader.assert_not_called()

    def test_public_checkout_inventory_reads_ordinary_live_wal(self) -> None:
        writer = checkouts._database()
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE live_snapshot_probe(value INTEGER)")
            writer.execute("INSERT INTO live_snapshot_probe VALUES(1)")
            writer.commit()
            wal = Path(str(self.checkout_db) + "-wal")
            shm = Path(str(self.checkout_db) + "-shm")
            self.assertTrue(wal.is_file())
            self.assertTrue(shm.is_file())
            inventory = checkouts.checkout_inventory(
                self.repo, include_processes=False,
                include_tasks=False, include_resources=False,
            )
            self.assertTrue(inventory["active_capacity"]["available"])
            self.assertTrue(wal.is_file())
            self.assertTrue(shm.is_file())
        finally:
            writer.close()

    def test_live_resource_wal_inventory_keeps_pinned_transaction(self) -> None:
        writer = checkouts.resources._database()
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE inventory_wal_probe(value INTEGER)")
            writer.execute("INSERT INTO inventory_wal_probe VALUES(1)")
            writer.commit()
            wal = Path(str(self.resource_db) + "-wal")
            shm = Path(str(self.resource_db) + "-shm")
            self.assertTrue(wal.is_file())
            self.assertTrue(shm.is_file())
            # Exercise the exact lease-reader fanout inside the pinned WAL scope.
            with checkouts._strict_inventory_readonly_scope():
                leases = checkouts._read_resource_leases()
            self.assertIsInstance(leases, list)
            inventory = checkouts.checkout_inventory(
                self.repo, include_processes=False,
                include_tasks=False, include_resources=True,
            )
            self.assertIn("worktrees", inventory)
            self.assertTrue(wal.is_file())
            self.assertTrue(shm.is_file())
        finally:
            writer.close()

    def test_live_task_wal_requires_durable_job_before_shm_access(self) -> None:
        writer = checkouts.tasks._database()
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE inventory_task_wal_probe(value INTEGER)")
            writer.execute("INSERT INTO inventory_task_wal_probe VALUES(1)")
            writer.commit()
            files = [self.task_db, Path(str(self.task_db) + "-wal"),
                     Path(str(self.task_db) + "-shm")]
            self.assertTrue(all(f.is_file() for f in files))
            before = {str(f): f.read_bytes() for f in files}

            def deny_task_wal(capability: str) -> None:
                if capability == "durable_job":
                    raise PermissionError("task WAL admission denied")

            with (
                patch.object(checkouts.operator, "_require_operator_mutation",
                             side_effect=deny_task_wal) as gate,
                checkouts._strict_inventory_readonly_scope(),
            ):
                with self.assertRaisesRegex(PermissionError, "task WAL admission denied"):
                    checkouts._readonly_connection(checkouts.tasks.TASK_DB)
            gate.assert_called_once_with("durable_job")
            self.assertEqual(before, {str(f): f.read_bytes() for f in files})
        finally:
            writer.close()

    def test_public_checkout_inventory_refuses_live_wal_without_shm(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / "source.sqlite3"
            target = directory / "target.sqlite3"
            keeper = sqlite3.connect(source)
            try:
                self.assertEqual(
                    "wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                )
                keeper.execute("PRAGMA wal_autocheckpoint=0")
                keeper.execute("CREATE TABLE proof(value INTEGER)")
                keeper.execute("INSERT INTO proof VALUES (42)")
                keeper.commit()
                source_wal = Path(str(source) + "-wal")
                self.assertGreater(source_wal.stat().st_size, 32)
                shutil.copyfile(source, target)
                shutil.copyfile(source_wal, Path(str(target) + "-wal"))
                before = {
                    item.name: item.read_bytes()
                    for item in directory.iterdir() if item.name.startswith("target")
                }
                self.assertNotIn("target.sqlite3-shm", before)
                with patch.object(checkouts, "CHECKOUT_DB", target):
                    with self.assertRaisesRegex(
                        RuntimeError, "Strict read-only snapshot unavailable"
                    ):
                        checkouts.grabowski_checkout_inventory(
                            str(self.repo),
                            include_processes=False,
                            include_tasks=False,
                            include_resources=False,
                        )
                after = {
                    item.name: item.read_bytes()
                    for item in directory.iterdir() if item.name.startswith("target")
                }
                self.assertEqual(before, after)
            finally:
                keeper.close()

    def test_public_checkout_inventory_rejects_nested_resource_and_task_wal(self) -> None:
        # Both fanouts run under the same no-SHM scope as checkout inventory.
        # A writer may have committed WAL bytes while no SHM sidecar exists.
        checkout = checkouts._database()
        checkout.close()
        self.assertFalse(Path(str(self.checkout_db) + "-wal").exists())
        for kind in ("resource", "task"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                source = directory / "source.sqlite3"
                target = directory / "observed.sqlite3"
                keeper = sqlite3.connect(source)
                try:
                    self.assertEqual(
                        "wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                    )
                    keeper.execute("PRAGMA wal_autocheckpoint=0")
                    keeper.execute("CREATE TABLE sample(value INTEGER)")
                    keeper.execute("INSERT INTO sample VALUES (42)")
                    keeper.commit()
                    shutil.copyfile(source, target)
                    shutil.copyfile(
                        Path(str(source) + "-wal"), Path(str(target) + "-wal")
                    )
                    before = {
                        item.name: item.read_bytes()
                        for item in directory.iterdir() if item.name.startswith("observed")
                    }
                    self.assertNotIn("observed.sqlite3-shm", before)
                    module = checkouts.resources if kind == "resource" else checkouts.tasks
                    database_name = "RESOURCE_DB" if kind == "resource" else "TASK_DB"
                    with patch.object(module, database_name, target), patch.object(
                        module, "_database",
                        side_effect=AssertionError("READ_ONLY requested writable SQLite"),
                    ) as writer:
                        with self.assertRaisesRegex(
                            RuntimeError, "Strict read-only snapshot unavailable"
                        ):
                            checkouts.grabowski_checkout_inventory(
                                str(self.repo), include_processes=False,
                                include_tasks=kind == "task",
                                include_resources=kind == "resource",
                            )
                    writer.assert_not_called()
                    self.assertEqual(
                        before, {
                            item.name: item.read_bytes()
                            for item in directory.iterdir()
                            if item.name.startswith("observed")
                        },
                    )
                finally:
                    keeper.close()

    def test_public_checkout_inventory_refuses_orphaned_shm(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            database = directory / "checkout.sqlite3"
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE proof(value INTEGER)")
            Path(str(database) + "-shm").write_bytes(b"orphaned-shm-marker")
            before = {p.name: p.read_bytes() for p in directory.iterdir()}
            with patch.object(checkouts, "CHECKOUT_DB", database):
                with self.assertRaisesRegex(
                    RuntimeError, "Strict read-only snapshot unavailable"
                ):
                    checkouts.grabowski_checkout_inventory(
                        str(self.repo),
                        include_processes=False,
                        include_tasks=False,
                        include_resources=False,
                    )
            self.assertEqual(before, {p.name: p.read_bytes() for p in directory.iterdir()})

    def test_public_checkout_inventory_missing_store_is_unavailable(self) -> None:
        missing = self.root / "never-created-inventory.sqlite3"
        with patch.object(checkouts, "CHECKOUT_DB", missing):
            with self.assertRaisesRegex(
                RuntimeError, "Strict read-only snapshot unavailable"
            ):
                checkouts.grabowski_checkout_inventory(
                    str(self.repo),
                    include_processes=False,
                    include_tasks=False,
                    include_resources=False,
                )
        self.assertFalse(missing.exists())

    def test_readonly_uncertainty_status_does_not_create_shm_on_live_wal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / "source.sqlite3"
            target = directory / "target.sqlite3"
            keeper = sqlite3.connect(source)
            try:
                self.assertEqual(
                    "wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                )
                keeper.execute("PRAGMA wal_autocheckpoint=0")
                keeper.execute("CREATE TABLE operation_uncertainty(fence_id TEXT)")
                keeper.execute("INSERT INTO operation_uncertainty VALUES('x')")
                keeper.commit()
                wal = Path(str(source) + "-wal")
                self.assertTrue(wal.is_file())
                shutil.copyfile(source, target)
                shutil.copyfile(wal, Path(str(target) + "-wal"))
                before = {
                    item.name: item.read_bytes()
                    for item in directory.iterdir() if item.name.startswith("target")
                }
                self.assertNotIn("target.sqlite3-shm", before)
                with patch.object(checkouts, "CHECKOUT_DB", target):
                    with self.assertRaisesRegex(
                        RuntimeError, "Strict read-only snapshot unavailable"
                    ):
                        checkouts.grabowski_checkout_uncertainty_status()
                after = {
                    item.name: item.read_bytes()
                    for item in directory.iterdir() if item.name.startswith("target")
                }
                self.assertEqual(before, after)
            finally:
                keeper.close()

    def test_readonly_uncertainty_status_absent_store_is_not_empty_success(self) -> None:
        missing = self.root / "never-created.sqlite3"
        with patch.object(checkouts, "CHECKOUT_DB", missing):
            with self.assertRaisesRegex(RuntimeError, "store is unavailable"):
                checkouts.grabowski_checkout_uncertainty_status()
        self.assertFalse(missing.exists())

    def test_internal_lifecycle_sqlite_reader_keeps_authorized_wal_support(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "live.sqlite3"
            keeper = sqlite3.connect(database)
            try:
                self.assertEqual(
                    "wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                )
                keeper.execute("CREATE TABLE proof(value INTEGER)")
                keeper.execute("INSERT INTO proof VALUES (42)")
                keeper.commit()
                reader = checkouts._readonly_connection(database)
                self.assertIsNotNone(reader)
                try:
                    self.assertEqual(
                        42, reader.execute("SELECT value FROM proof").fetchone()[0]
                    )
                finally:
                    reader.close()
            finally:
                keeper.close()


    def test_readonly_uncertainty_status_rejects_orphaned_shm_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "quiescent.sqlite3"
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT)")
                connection.execute("INSERT INTO metadata VALUES ('schema_version', '1')")
                connection.execute("CREATE TABLE operation_uncertainty(fence_id TEXT)")
            shm = Path(str(database) + "-shm")
            shm.write_bytes(b"orphaned-shm-marker")
            before = {p.name: p.read_bytes() for p in Path(temporary).iterdir()}
            with patch.object(checkouts, "CHECKOUT_DB", database):
                with self.assertRaisesRegex(RuntimeError, "Strict read-only snapshot unavailable"):
                    checkouts.grabowski_checkout_uncertainty_status()
            self.assertEqual(before, {p.name: p.read_bytes() for p in Path(temporary).iterdir()})

    def test_readonly_uncertainty_status_rejects_legacy_schema_as_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "legacy.sqlite3"
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT)")
                connection.execute("INSERT INTO metadata VALUES ('schema_version', '1')")
            with patch.object(checkouts, "CHECKOUT_DB", database):
                with self.assertRaisesRegex(RuntimeError, "schema is not observable"):
                    checkouts.grabowski_checkout_uncertainty_status()

    def test_readonly_uncertainty_status_reads_quiescent_store(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "status.sqlite3"
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT)")
                connection.execute("INSERT INTO metadata VALUES ('schema_version', '1')")
                connection.execute(
                    "CREATE TABLE operation_uncertainty("
                    "fence_id TEXT PRIMARY KEY, cleared_at_unix INTEGER, created_at_unix INTEGER)"
                )
            with patch.object(checkouts, "CHECKOUT_DB", database):
                result = checkouts.grabowski_checkout_uncertainty_status()
            self.assertEqual({"fences": [], "count": 0, "truncated": False}, result)
            self.assertEqual(["status.sqlite3"], [p.name for p in Path(temporary).iterdir()])


if __name__ == "__main__":
    unittest.main()
