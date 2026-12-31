from __future__ import annotations

from pathlib import Path
import hashlib
import json
import sqlite3
import sys
import tempfile
import threading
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

import grabowski_merge_guard as merge_guard
import grabowski_resources as resources
import grabowski_work_admission as work_admission

REPOSITORY_ID = merge_guard._merge_guard_identifier("repository", "heimgewebe/grabowski")
MAIN_BRANCH_ID = merge_guard._merge_guard_identifier("branch", "main")
WORK_BRANCH_ID = merge_guard._merge_guard_identifier("branch", "feat/work")

class ResourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.database = self.root / "state" / "resources.sqlite3"
        self.patch = patch.object(resources, "RESOURCE_DB", self.database)
        self.patch.start()

    def tearDown(self) -> None:
        self.patch.stop()
        self.temporary.cleanup()

    def test_active_scope_atomic_parent(self):
        self._exercise_scope_parent(recovered=True)

    def test_active_scope_ordinary_pickup_parent(self):
        self._exercise_scope_parent(recovered=False)

    def _exercise_scope_parent(self, *, recovered):
        run = "BUR-RUN-20261214T111910Z-1234567890"
        owner = "bureau-run:" + run
        keys = ["path:" + str(self.root / name) for name in ("a", "b", "c")]
        opts = dict(purpose=f"Bureau coordinated pickup {run} group other",
                    _commit_precondition=lambda: None, _bureau_scope_generation=True)
        meta = dict(run_id=run, task_id="TEST-SCOPE", pickup_group="other",
                    pickup_schema_version=1, claim_intent_sha256="a" * 64)
        parent_options = opts if recovered else {"purpose": opts["purpose"]}
        old = resources.acquire_resources(
            owner, keys[:2], metadata=meta, **parent_options
        )["leases"]
        parent = (keys[2], "a" * 64, old)
        new = dict(meta, claim_intent_sha256="b" * 64)

        journal = []
        def extend(bound, record=journal.append):
            return resources.acquire_resources(
                owner, keys, metadata=new, _active_scope_parent=bound, _active_scope_journal=record, **opts
            )["leases"]

        with self.assertRaises(RuntimeError):
            extend((keys[2], "c" * 64, old))
        with self.assertRaises(RuntimeError):
            extend((keys[2], "a" * 64, [old[0], dict(old[1], metadata_sha256="d" * 64)]))
        self.assertEqual(resources.list_resources(owner_id=owner), old)
        def fail_write(result):
            raise OSError("journal unavailable")

        with self.assertRaises(OSError):
            extend(parent, fail_write)
        self.assertEqual(resources.list_resources(owner_id=owner), old)
        after = extend(parent)
        self.assertEqual([item["leases"] for item in journal], [after])
        self.assertEqual(len(after), 3)
        for before, current in zip(old, after[:2]):
            self.assertEqual(current["acquired_at_unix"], before["acquired_at_unix"])
            self.assertNotEqual(current["metadata_sha256"], before["metadata_sha256"])
        with self.assertRaises(RuntimeError):
            extend(parent)
        self.assertEqual(resources.list_resources(owner_id=owner), after)

    def test_bureau_runtime_exact_67_resources_fit_one_atomic_lease(self) -> None:
        keys = ["path:" + str(self.root / ("stage-%03d" % i)) for i in range(67)]
        self.assertEqual(67, len(resources.normalize_resource_keys(keys)))
        owner = "operator:bureau-exact-67-resource-test"
        resources.acquire_resources(owner, keys, purpose="Bureau exact bound set")
        self.assertEqual(67, len(resources.list_resources(owner_id=owner)))
        resources.release_resources(owner, keys)

        excess = ["path:" + str(self.root / ("stage-%03d" % i)) for i in range(97)]
        with self.assertRaisesRegex(ValueError, "at most 96 resource keys"):
            resources.normalize_resource_keys(excess)

    def test_resource_writer_connections_are_closed_across_lease_lifecycle(self) -> None:
        # SQLite's connection context manager commits but does not close.
        # Hold references to every connection so garbage collection cannot
        # accidentally conceal a leaked WAL writer on either Python version.
        key = "component:resource-writer-close-regression"
        owner = "operator:resource-writer-close-regression"
        original_database = resources._database
        opened: list[sqlite3.Connection] = []

        def record_connection() -> sqlite3.Connection:
            connection = original_database()
            opened.append(connection)
            return connection

        with patch.object(resources, "_database", side_effect=record_connection):
            resources.acquire_resources(owner, [key], purpose="test connection close")
            self.assertTrue(opened)
            for connection in opened:
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
            opened.clear()

            lease = resources.inspect_resource(key)
            self.assertIsNotNone(lease)
            self.assertTrue(opened)
            for connection in opened:
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
            opened.clear()

            resources.renew_resources(owner, [key], ttl_seconds=2400)
            self.assertTrue(opened)
            for connection in opened:
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
            opened.clear()

            with self.assertRaises(PermissionError):
                resources.renew_resources("operator:other-owner", [key])
            self.assertTrue(opened)
            for connection in opened:
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
            opened.clear()

            resources.release_resources(owner, [key])
            self.assertTrue(opened)
            for connection in opened:
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")

        self.assertFalse(Path(str(self.database) + "-wal").exists())
        self.assertFalse(Path(str(self.database) + "-shm").exists())

    def test_resource_mutating_inspection_connections_close_with_held_refs(self) -> None:
        # A sqlite3 connection context commits but does not close. Retain
        # references so Python 3.10 refcounting cannot hide the WAL leak.
        key = "component:resource-mutating-inspection-close"
        owner = "operator:resource-mutating-inspection-close"
        resources.acquire_resources(owner, [key], purpose="test reader close")
        original_database = resources._database
        opened: list[sqlite3.Connection] = []

        def record_connection() -> sqlite3.Connection:
            connection = original_database()
            opened.append(connection)
            return connection

        with patch.object(resources, "_database", side_effect=record_connection):
            self.assertEqual(1, resources.count_resources(read_only=False))
            listed = resources.list_resources(owner_id=owner, read_only=False)
            self.assertEqual([key], [item["resource_key"] for item in listed])
            self.assertIn(key, resources.inspect_resources([key]))

        self.assertEqual(3, len(opened))
        for connection in opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")
        for suffix in ("-wal", "-shm"):
            self.assertFalse(Path(str(self.database) + suffix).exists())

    def test_task_terminalization_inspection_closes_held_sqlite_connections(self) -> None:
        # The Task start path consults this resource store while setting
        # a running state. A retained open handle leaves WAL/SHM sidecars.
        task_id = "0" * 24
        initialized = resources._database()
        initialized.close()
        original_database = resources._database
        opened: list[sqlite3.Connection] = []

        def record_connection() -> sqlite3.Connection:
            connection = original_database()
            opened.append(connection)
            return connection

        with patch.object(resources, "_database", side_effect=record_connection):
            self.assertIsNone(resources.task_terminalization_record(task_id))
            self.assertEqual({}, resources.task_terminalization_records([task_id]))

        self.assertEqual(2, len(opened))
        for connection in opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")
        for sidecar in ("-wal", "-shm"):
            self.assertFalse(Path(str(self.database) + sidecar).exists())

    def scope_manifest(
        self, repository: Path, *, name: str, path: Path, effects: list[str] | None = None
    ) -> dict[str, object]:
        return {
            "schema_version": 1,
            "repository": str(repository),
            "task_id": f"TASK-{name.upper()}",
            "base_head": "0" * 40,
            "head": "a" * 40,
            "branch": f"feat/{name}",
            "worktree": str(repository.parent / "worktrees" / name),
            "effects": effects or ["write"],
            "paths": [str(path)],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }

    def work_lane_metadata(
        self, repository: Path, *, target: Path, lane_id: str
    ) -> dict[str, object]:
        return {
            "schema_version": 1,
            "kind": "grabowski.work_lane",
            "lane_id": lane_id,
            "repo": str(repository),
            "target_path": str(target),
        }

    def operation_scope(
        self,
        repository: Path,
        resource_key: str,
        *,
        effect_class: str = "publication",
        operation_class: str = "push",
        branches: list[str] | None = None,
        pull_requests: list[int] | None = None,
        scope_complete: bool = True,
    ) -> dict[str, object]:
        return resources.operation_scope_contract(
            resource_key,
            repository=str(repository),
            effect_class=effect_class,
            operation_class=operation_class,
            branches=branches or [],
            pull_requests=pull_requests or [],
            scope_complete=scope_complete,
        )

    def _pending_terminalization(
        self,
        task_id: str,
        *,
        prepared_at_unix: int,
    ) -> dict[str, object]:
        owner = f"task:{task_id}"
        key = f"component:pending-{task_id}"
        resources.acquire_resources(
            owner,
            [key],
            purpose="pending terminalization fixture",
            ttl_seconds=120,
            metadata={"task_id": task_id, "attempt": 1},
        )
        projection = {
            "task_id": task_id,
            "state": "failed",
            "updated_at_unix": prepared_at_unix,
            "launcher_json": "{}",
            "last_observation_json": "{}",
            "unit": f"grabowski-task-{task_id}-a1.service",
            "authoritative_unit": f"grabowski-task-{task_id}-a1.service",
            "attempt": 1,
        }
        with patch.object(resources, "_now", return_value=prepared_at_unix):
            return resources.begin_task_terminalization(
                task_id,
                1,
                owner,
                "failed",
                [key],
                task_projection=projection,
                observation_sha256="d" * 64,
            )

    def _promote_to_additive_schema_v2(self, *, incomplete: bool = False) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database) as connection:
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO metadata(key, value) VALUES('schema_version', '1');
                CREATE TABLE leases (
                    resource_key TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    acquired_at_unix INTEGER NOT NULL,
                    updated_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    metadata_sha256 TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    reclaimed_from_owner TEXT
                );
                """
            )
            connection.execute(
                """
                CREATE TABLE task_authority_adoptions (
                    task_id TEXT PRIMARY KEY,
                    guard_owner_id TEXT NOT NULL,
                    lease_owner_id TEXT NOT NULL,
                    acquired_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    binding_sha256 TEXT NOT NULL
                )
                """
            )
            if not incomplete:
                connection.execute(
                    """
                    CREATE TABLE task_terminalizations (
                        task_id TEXT PRIMARY KEY,
                        attempt INTEGER NOT NULL,
                        lease_owner_id TEXT NOT NULL,
                        terminal_state TEXT NOT NULL,
                        phase TEXT NOT NULL,
                        task_projection_json TEXT NOT NULL,
                        task_projection_sha256 TEXT NOT NULL,
                        requested_resource_keys_json TEXT NOT NULL,
                        requested_resource_keys_sha256 TEXT NOT NULL,
                        prior_leases_json TEXT NOT NULL,
                        prior_leases_sha256 TEXT NOT NULL,
                        revoked_resource_keys_json TEXT NOT NULL,
                        missing_resource_keys_json TEXT NOT NULL,
                        observation_sha256 TEXT NOT NULL,
                        prepared_at_unix INTEGER NOT NULL,
                        leases_revoked_at_unix INTEGER NOT NULL,
                        projected_at_unix INTEGER,
                        lifecycle_receipt_sha256 TEXT,
                        recovery_status TEXT NOT NULL,
                        transition_sha256 TEXT NOT NULL
                    )
                    """
                )
            connection.execute(
                "UPDATE metadata SET value='2' WHERE key='schema_version'"
            )
            connection.execute(
                """
                INSERT INTO task_authority_adoptions(
                    task_id, guard_owner_id, lease_owner_id,
                    acquired_at_unix, expires_at_unix, binding_sha256
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                ("task-v2", "guard-v2", "lease-v2", 1, 2, "a" * 64),
            )
            connection.commit()

    def test_additive_schema_v2_migrates_and_preserves_task_lifetime_state(self) -> None:
        self._promote_to_additive_schema_v2()

        resources.acquire_resources(
            "owner-v2", ["port:9222"], purpose="schema v2 compatibility", ttl_seconds=60
        )

        with sqlite3.connect(self.database) as connection:
            self.assertEqual(
                "3",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                "1",
                connection.execute(
                    "SELECT value FROM metadata "
                    "WHERE key='resource_lease_contract_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                ("task-v2", "guard-v2", "lease-v2", 1, 2, "a" * 64),
                connection.execute(
                    """
                    SELECT task_id, guard_owner_id, lease_owner_id,
                           acquired_at_unix, expires_at_unix, binding_sha256
                    FROM task_authority_adoptions
                    """
                ).fetchone(),
            )
            self.assertEqual(
                1,
                connection.execute(
                    "SELECT COUNT(*) FROM leases WHERE owner_id='owner-v2'"
                ).fetchone()[0],
            )
            indexes = {
                row[1]
                for row in connection.execute(
                    "PRAGMA index_list(task_terminalizations)"
                )
            }
            self.assertIn("task_terminalizations_pending_idx", indexes)

    def test_incomplete_additive_schema_v2_fails_closed(self) -> None:
        self._promote_to_additive_schema_v2(incomplete=True)

        with self.assertRaisesRegex(RuntimeError, "Unsupported resource database schema"):
            resources.count_resources()

    def test_schema_v3_missing_lease_contract_is_promoted_without_schema_bump(self) -> None:
        resources.acquire_resources(
            "owner-before-contract",
            ["component:lease-contract-fixture"],
            purpose="preserve lease across contract metadata promotion",
            ttl_seconds=120,
        )
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "DELETE FROM metadata WHERE key='resource_lease_contract_version'"
            )
            connection.commit()
        before = self.database.read_bytes()
        before_stat = self.database.stat()

        inventory = resources.grabowski_resource_list(schema_only=True)

        self.assertEqual("3", inventory["observed_version"])
        self.assertIsNone(inventory["lease_contract_observed_version"])
        self.assertEqual("1", inventory["lease_contract_current_version"])
        self.assertEqual("missing", inventory["lease_contract_status"])
        self.assertEqual("lease_contract_metadata_required", inventory["status"])
        self.assertTrue(inventory["migration_required"])
        self.assertFalse(inventory["write_compatible"])
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)

        self.assertEqual(1, resources.count_resources())

        with sqlite3.connect(self.database) as connection:
            metadata = dict(connection.execute("SELECT key, value FROM metadata"))
            self.assertEqual("3", metadata["schema_version"])
            self.assertEqual("1", metadata["resource_lease_contract_version"])
            self.assertEqual(
                1,
                connection.execute(
                    "SELECT COUNT(*) FROM leases "
                    "WHERE owner_id='owner-before-contract'"
                ).fetchone()[0],
            )
        backups = self._resource_migration_backups()
        self.assertEqual(1, len(backups))
        with sqlite3.connect(backups[0]) as backup:
            self.assertEqual(
                "3",
                backup.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            self.assertIsNone(
                backup.execute(
                    "SELECT value FROM metadata "
                    "WHERE key='resource_lease_contract_version'"
                ).fetchone()
            )

    def test_schema_v3_missing_reconcile_revision_contract_is_backed_up_and_promoted(self) -> None:
        resources.acquire_resources(
            "owner-before-reconcile-contract",
            ["component:reconcile-contract-fixture"],
            purpose="preserve resource store before reconcile revision promotion",
            ttl_seconds=120,
        )
        with sqlite3.connect(self.database) as connection:
            trigger_names = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger' AND name LIKE 'resource_reconcile_%_v1'"
                )
            ]
            for trigger_name in trigger_names:
                connection.execute(f'DROP TRIGGER "{trigger_name}"')
            connection.execute(
                "DELETE FROM metadata WHERE key IN (?, ?)",
                (
                    resources.RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
                    resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,
                ),
            )
            connection.commit()

        self.assertEqual(
            "3:reconcile-revision-contract-missing",
            resources._preflight_resource_store(),
        )

        self.assertEqual(1, resources.count_resources())

        with sqlite3.connect(self.database) as connection:
            metadata = dict(connection.execute("SELECT key, value FROM metadata"))
            self.assertEqual(
                resources.RESOURCE_RECONCILE_REVISION_CONTRACT_VERSION,
                metadata[resources.RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY],
            )
            revision_token = metadata[
                resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY
            ]
            self.assertRegex(revision_token, r"\A[0-9a-f]{64}\Z")
            observed_triggers = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger' AND name LIKE 'resource_reconcile_%_v1'"
                )
            }
        self.assertEqual(
            set(resources._resource_reconcile_revision_trigger_sql()),
            observed_triggers,
        )

        backups = self._resource_migration_backups()
        self.assertEqual(1, len(backups))
        with sqlite3.connect(backups[0]) as backup:
            backup_metadata = dict(backup.execute("SELECT key, value FROM metadata"))
            self.assertNotIn(
                resources.RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
                backup_metadata,
            )
            self.assertNotIn(
                resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,
                backup_metadata,
            )
            self.assertEqual(
                [],
                backup.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger' AND name LIKE 'resource_reconcile_%_v1'"
                ).fetchall(),
            )

    def test_resource_reconcile_revision_trigger_tracks_direct_sql_mutation(self) -> None:
        terminalization = self._pending_terminalization(
            "d" * 24,
            prepared_at_unix=100,
        )
        before = resources._reconcile_revision_snapshot()
        self.assertIsNotNone(before)
        assert before is not None
        before_revision = before["revision"]

        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE task_terminalizations "
                "SET recovery_status='recovered_legacy_row_first' "
                "WHERE task_id=?",
                (terminalization["task_id"],),
            )
            connection.commit()

        after = resources._reconcile_revision_snapshot()
        self.assertIsNotNone(after)
        assert after is not None
        self.assertRegex(before_revision, r"\A[0-9a-f]{64}\Z")
        self.assertRegex(after["revision"], r"\A[0-9a-f]{64}\Z")
        self.assertNotEqual(before_revision, after["revision"])

    def test_resource_reconcile_revision_trigger_rejects_malformed_token(self) -> None:
        terminalization = self._pending_terminalization(
            "e" * 24,
            prepared_at_unix=101,
        )
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE metadata SET value='broken' WHERE key=?",
                (resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
            )
            with self.assertRaisesRegex(
                sqlite3.IntegrityError,
                "resource reconcile revision token is invalid",
            ):
                connection.execute(
                    "UPDATE task_terminalizations "
                    "SET recovery_status='recovered_legacy_row_first' "
                    "WHERE task_id=?",
                    (terminalization["task_id"],),
                )
            connection.rollback()

        with sqlite3.connect(self.database) as connection:
            recovery_status = connection.execute(
                "SELECT recovery_status FROM task_terminalizations WHERE task_id=?",
                (terminalization["task_id"],),
            ).fetchone()[0]
        self.assertNotEqual("recovered_legacy_row_first", recovery_status)


    def test_resource_reconcile_revision_trigger_rejects_blob_token(self) -> None:
        terminalization = self._pending_terminalization(
            "f" * 24,
            prepared_at_unix=102,
        )
        with sqlite3.connect(self.database) as connection:
            before_status = connection.execute(
                "SELECT recovery_status FROM task_terminalizations WHERE task_id=?",
                (terminalization["task_id"],),
            ).fetchone()[0]
            connection.execute(
                "UPDATE metadata SET value=zeroblob(64) WHERE key=?",
                (resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
            )
            self.assertEqual(
                ("blob", 64),
                connection.execute(
                    "SELECT typeof(value), length(value) FROM metadata WHERE key=?",
                    (resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
                ).fetchone(),
            )
            with self.assertRaisesRegex(
                sqlite3.IntegrityError,
                "resource reconcile revision token is invalid",
            ):
                connection.execute(
                    "UPDATE task_terminalizations "
                    "SET recovery_status='recovered_legacy_row_first' "
                    "WHERE task_id=?",
                    (terminalization["task_id"],),
                )
            connection.rollback()

        with sqlite3.connect(self.database) as connection:
            after_status = connection.execute(
                "SELECT recovery_status FROM task_terminalizations WHERE task_id=?",
                (terminalization["task_id"],),
            ).fetchone()[0]
        self.assertEqual(before_status, after_status)

    def test_resource_reconcile_revision_tracks_replace_task_lease_to_non_task(
        self,
    ) -> None:
        resource_key = "service:reconcile-resource-replace.service"
        resources.acquire_resources(
            "task:replace-resource-owner",
            [resource_key],
            purpose="prove REPLACE cannot bypass reconcile revision tracking",
            ttl_seconds=60,
        )
        before = resources._reconcile_revision_snapshot()
        self.assertIsNotNone(before)
        assert before is not None

        with sqlite3.connect(self.database) as connection:
            connection.execute("PRAGMA recursive_triggers=OFF")
            self.assertEqual(
                0, connection.execute("PRAGMA recursive_triggers").fetchone()[0]
            )
            columns = [
                str(row[1]) for row in connection.execute("PRAGMA table_info(leases)")
            ]
            row = list(
                connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?", (resource_key,)
                ).fetchone()
            )
            row[columns.index("owner_id")] = "operator:replacement-proof"
            names = ", ".join(f'"{name}"' for name in columns)
            placeholders = ", ".join("?" for _ in columns)
            connection.execute(
                f"INSERT OR REPLACE INTO leases ({names}) VALUES ({placeholders})",
                row,
            )
            connection.commit()

        after = resources._reconcile_revision_snapshot()
        self.assertIsNotNone(after)
        assert after is not None
        self.assertNotEqual(before["revision"], after["revision"])

    def test_resource_reconcile_revision_ignores_unrelated_lease(self) -> None:
        with resources._database():
            pass
        before = resources._reconcile_revision_snapshot()
        self.assertIsNotNone(before)
        assert before is not None
        resources.acquire_resources(
            "reconcile-non-task-owner",
            ["component:reconcile-non-task-lease"],
            purpose="prove unrelated leases do not churn reconcile cursors",
            ttl_seconds=60,
        )
        after = resources._reconcile_revision_snapshot()
        self.assertIsNotNone(after)
        assert after is not None
        self.assertEqual(before["revision"], after["revision"])

    def test_lease_projection_read_guard_pins_contract_and_rows_to_one_snapshot(self) -> None:
        key = "component:lease-snapshot-proof"
        resources.acquire_resources(
            "snapshot-owner",
            [key],
            purpose="prove contract and lease rows share one read snapshot",
            ttl_seconds=120,
        )
        with sqlite3.connect(self.database) as connection:
            mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        self.assertEqual("wal", str(mode).lower())

        with resources._resource_readonly_sqlite(self.database) as reader:
            self.assertEqual(
                "1",
                resources._begin_resource_lease_projection_read(
                    reader, quick_integrity=True
                ),
            )
            self.assertEqual(
                "snapshot-owner",
                reader.execute(
                    "SELECT owner_id FROM leases WHERE resource_key=?", (key,)
                ).fetchone()[0],
            )
            with sqlite3.connect(self.database) as writer:
                writer.execute(
                    "UPDATE metadata SET value='2' "
                    "WHERE key='resource_lease_contract_version'"
                )
                writer.execute(
                    "UPDATE leases SET owner_id='future-owner' WHERE resource_key=?",
                    (key,),
                )
                writer.commit()
            self.assertEqual(
                "1",
                reader.execute(
                    "SELECT value FROM metadata "
                    "WHERE key='resource_lease_contract_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                "snapshot-owner",
                reader.execute(
                    "SELECT owner_id FROM leases WHERE resource_key=?", (key,)
                ).fetchone()[0],
            )

        with sqlite3.connect(self.database) as current:
            self.assertEqual(
                "2",
                current.execute(
                    "SELECT value FROM metadata "
                    "WHERE key='resource_lease_contract_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                "future-owner",
                current.execute(
                    "SELECT owner_id FROM leases WHERE resource_key=?", (key,)
                ).fetchone()[0],
            )

    def test_future_lease_contract_fails_closed_without_side_effects(self) -> None:
        resources.count_resources()
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE metadata SET value='2' "
                "WHERE key='resource_lease_contract_version'"
            )
            connection.commit()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_sidecars = sorted(
            item.name for item in self.database.parent.glob(self.database.name + "-*")
        )

        with self.assertRaisesRegex(RuntimeError, "lease contract version"):
            resources.count_resources()

        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            before_sidecars,
            sorted(
                item.name for item in self.database.parent.glob(self.database.name + "-*")
            ),
        )
        inventory = resources.grabowski_resource_list(schema_only=True)
        self.assertEqual("unsupported_future_lease_contract", inventory["status"])
        self.assertEqual("unsupported", inventory["lease_contract_status"])

    def test_malformed_lease_contract_fails_closed_without_side_effects(self) -> None:
        resources.count_resources()
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE metadata SET value='not-a-version' "
                "WHERE key='resource_lease_contract_version'"
            )
            connection.commit()
        before = self.database.read_bytes()
        before_stat = self.database.stat()

        with self.assertRaisesRegex(RuntimeError, "lease contract version is malformed"):
            resources.count_resources()

        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)

    def test_raced_away_current_resource_store_is_not_recreated(self) -> None:
        with resources._database():
            pass
        self.database.unlink()
        with patch.object(resources, "_preflight_resource_store", return_value="3"):
            with self.assertRaises(sqlite3.OperationalError):
                resources._database()
        self.assertFalse(self.database.exists())

    def test_corrupt_resource_store_fails_without_side_effects(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        payload = b"not-a-sqlite-resource-store\x00corrupt"
        self.database.write_bytes(payload)
        before_stat = self.database.stat()
        with self.assertRaisesRegex(RuntimeError, "corrupt"):
            resources.count_resources()
        self.assertEqual(payload, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            [], list(self.database.parent.glob(self.database.name + "-*"))
        )
        self.assertEqual([], self._resource_migration_backups())

    def test_malformed_resource_metadata_fails_without_side_effects(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database) as connection:
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT, value TEXT NOT NULL);
                INSERT INTO metadata VALUES('schema_version', '1');
                INSERT INTO metadata VALUES('schema_version', '2');
                CREATE TABLE leases (resource_key TEXT PRIMARY KEY);
                """
            )
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        with self.assertRaisesRegex(RuntimeError, "metadata table is malformed"):
            resources.count_resources()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            [], list(self.database.parent.glob(self.database.name + "-*"))
        )
        self.assertEqual([], self._resource_migration_backups())

    def test_public_resource_inspect_never_initializes_missing_store(self) -> None:
        with (
            patch.object(resources, "_database") as initializing_store,
            patch.object(
                resources.operator, "_require_operator_mutation",
                side_effect=PermissionError("mutation denied"),
            ) as mutation_guard,
        ):
            with self.assertRaisesRegex(RuntimeError, "explicit initialization"):
                resources.grabowski_resource_inspect("port:9501")
        initializing_store.assert_not_called()
        mutation_guard.assert_not_called()
        self.assertFalse(self.database.exists())

    def test_public_resource_inspect_reads_existing_store_without_mutation(self) -> None:
        writer = resources._database()
        writer.close()
        before = self.database.read_bytes()
        with (
            patch.object(resources, "_database") as initializing_store,
            patch.object(
                resources.operator, "_require_operator_mutation",
                side_effect=PermissionError("mutation denied"),
            ) as mutation_guard,
        ):
            result = resources.grabowski_resource_inspect("port:9501")
        self.assertEqual({"resource_key": "port:9501", "lease": None}, result)
        self.assertEqual(before, self.database.read_bytes())
        initializing_store.assert_not_called()
        mutation_guard.assert_not_called()

    def test_unknown_resource_schema_still_fails_closed(self) -> None:
        # Store initialization is an explicitly mutating fixture step.
        initialized = resources._database()
        initialized.close()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "UPDATE metadata SET value='4' WHERE key='schema_version'"
            )
            connection.commit()
        finally:
            connection.close()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_sidecars = {
            item.name for item in self.database.parent.glob(self.database.name + "-*")
        }
        # Both observed future schemas and active WAL sidecars are explicit
        # fail-closed read-only outcomes. Neither may initialize or migrate.
        with self.assertRaisesRegex(
            RuntimeError,
            "requires an explicit schema migration|Strict read-only snapshot unavailable",
        ):
            resources.count_resources(read_only=True)
        # The READ_ONLY boundary must not touch the source or its sidecars.
        # The subsequent explicitly mutating _database() preflight has a
        # different contract and may create WAL/SHM on a quiescent WAL store.
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            before_sidecars,
            {item.name for item in self.database.parent.glob(self.database.name + "-*")},
        )
        with self.assertRaisesRegex(RuntimeError, "Unsupported resource database schema"):
            resources._database()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual([], self._resource_migration_backups())

    def test_normalizes_typed_resource_keys(self) -> None:
        self.assertEqual(resources.normalize_resource_key("port:09222"), "port:9222")
        self.assertEqual(resources.normalize_resource_key("display::17"), "display:17")
        self.assertEqual(resources.normalize_resource_key("host:heim-pc"), "host:heim-pc")
        self.assertEqual(
            resources.normalize_resource_key(
                "component:github-branch:heimgewebe-grabowski:feat/captain"
            ),
            "component:github-branch:heimgewebe-grabowski:feat/captain",
        )
        with self.assertRaises(ValueError):
            resources.normalize_resource_key("service:github-branch:feat/captain")
        self.assertEqual(
            resources.normalize_resource_key(f"path:{self.root}/a/../b"),
            f"path:{self.root}/b",
        )
        with self.assertRaises(ValueError):
            resources.normalize_resource_key("path:relative")
        with self.assertRaises(ValueError):
            resources.normalize_resource_key("port:70000")

    def test_host_resource_lease_is_exclusive(self) -> None:
        key = "host:heim-pc"
        acquired = resources.acquire_resources(
            "owner-a", [key], purpose="exclusive host work", ttl_seconds=60
        )
        self.assertEqual(key, acquired["leases"][0]["resource_key"])
        self.assertEqual("owner-a", resources.inspect_resource(key)["owner_id"])
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "owner-b", [key], purpose="conflicting host work", ttl_seconds=60
            )

    def test_exact_path_resource_leases_remain_exact_identities(self) -> None:
        parent = f"path:{self.root / 'repo' / 'src'}"
        child = f"path:{self.root / 'repo' / 'src' / 'module.py'}"

        resources.acquire_resources(
            "owner-parent", [parent], purpose="exact parent", ttl_seconds=60
        )
        result = resources.acquire_resources(
            "owner-child", [child], purpose="exact child", ttl_seconds=60
        )

        self.assertEqual(child, result["leases"][0]["resource_key"])

    def test_public_resource_acquire_rejects_spoofed_work_lane_metadata(self) -> None:
        repository = self.root / "repo"
        lane_id = "f" * 32
        metadata = self.work_lane_metadata(
            repository, target=self.root / "lane-spoof", lane_id=lane_id
        )

        with self.assertRaisesRegex(ValueError, "server-owned authority surface"):
            resources.grabowski_resource_acquire(
                f"lane:{lane_id}",
                [f"path:{repository / 'src'}"],
                "spoofed lane scope",
                60,
                metadata,
            )
        self.assertEqual(0, resources.count_resources())

    def test_public_resource_acquire_rejects_spoofed_user_systemd_subtree_authority(
        self,
    ) -> None:
        with patch.object(resources.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(
                ValueError, "unit_file_config_root.*server-owned authority surface"
            ):
                resources.grabowski_resource_acquire(
                    "operator:spoof-user-systemd-scope",
                    ["path:/"],
                    "spoofed user-systemd subtree authority",
                    60,
                    {
                        "unit": "demo.service",
                        "action": "enable",
                        "unit_file_config_root": "/",
                    },
                )
        self.assertEqual(0, resources.count_resources())

    def test_public_resource_acquire_rejects_forged_refresh_executor_metadata(self):
        # The existing executor_unit is the server-owned reserved-operation
        # attestation consumed by Bureau. Neither it nor the acquisition
        # journal marker can be supplied through the generic lease API.
        for field, value in (
            ("executor_unit", "grabowski-task-" + "a" * 24 + "-a1.service"),
            ("runtime_refresh_executor_prelaunch_acquisition_v1", {"task_id": "a" * 24}),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "server-owned authority surface"):
                    resources.grabowski_resource_acquire(
                        "runtime-refresh:" + "b" * 16,
                        [f"path:{self.root / 'refresh'}"],
                        "forged reserved executor metadata",
                        60,
                        {"intent_sha256": "b" * 64, field: value},
                    )
                self.assertEqual(0, resources.count_resources())

    def test_public_resource_acquire_rejects_spoofed_bureau_publication_authority_metadata(
        self,
    ) -> None:
        repository = self.root / "repo"
        metadata = {
            "kind": resources.BUREAU_TASK_PUBLICATION_AUTHORITY_KIND,
            "authority_action_class": "task_creation_from_external_evidence",
            "authority_capability": "bureau_mutation",
            "task_id": "INIT-T001",
            "operation": "registry-publication",
            "proposal_sha256": "c" * 64,
            "bureau_phase": "work",
        }

        with self.assertRaisesRegex(ValueError, "server-owned authority surface"):
            resources.grabowski_resource_acquire(
                "operator:spoof",
                [f"path:{repository / 'registry'}"],
                "spoofed Bureau publication authority",
                60,
                metadata,
            )
        self.assertEqual(0, resources.count_resources())

    def test_work_lane_write_scopes_conflict_on_parent_child_overlap(self) -> None:
        repository = self.root / "repo"
        parent = f"path:{repository / 'src'}"
        child = f"path:{repository / 'src' / 'module.py'}"
        sibling = f"path:{repository / 'tests' / 'test_module.py'}"
        parent_metadata = self.work_lane_metadata(
            repository, target=self.root / "lane-parent", lane_id="a" * 32
        )
        child_metadata = self.work_lane_metadata(
            repository, target=self.root / "lane-child", lane_id="b" * 32
        )
        sibling_metadata = self.work_lane_metadata(
            repository, target=self.root / "lane-sibling", lane_id="c" * 32
        )

        resources.acquire_resources(
            f"lane:{'a' * 32}",
            [parent],
            purpose="lane parent scope",
            ttl_seconds=60,
            metadata=parent_metadata,
        )
        resources.acquire_resources(
            f"lane:{'c' * 32}",
            [sibling],
            purpose="disjoint lane scope",
            ttl_seconds=60,
            metadata=sibling_metadata,
        )
        with self.assertRaises(resources.ResourceConflict) as raised:
            resources.acquire_resources(
                f"lane:{'b' * 32}",
                [child],
                purpose="nested lane scope",
                ttl_seconds=60,
                metadata=child_metadata,
            )
        self.assertEqual(parent, raised.exception.resource_key)

        resources.release_resources(f"lane:{'a' * 32}", [parent])
        resources.acquire_resources(
            f"lane:{'b' * 32}",
            [child],
            purpose="lane child scope",
            ttl_seconds=60,
            metadata=child_metadata,
        )
        with self.assertRaises(resources.ResourceConflict) as raised:
            resources.acquire_resources(
                f"lane:{'a' * 32}",
                [parent],
                purpose="lane parent scope",
                ttl_seconds=60,
                metadata=parent_metadata,
            )
        self.assertEqual(child, raised.exception.resource_key)

    def test_work_lane_scopes_conflict_across_nested_repository_boundaries(self) -> None:
        outer = self.root / "outer"
        nested = outer / "nested"
        parent = f"path:{nested}"
        child = f"path:{nested / 'module.py'}"
        outer_metadata = self.work_lane_metadata(
            outer, target=self.root / "lane-outer", lane_id="1" * 32
        )
        nested_metadata = self.work_lane_metadata(
            nested, target=self.root / "lane-nested", lane_id="2" * 32
        )

        resources.acquire_resources(
            f"lane:{'1' * 32}",
            [parent],
            purpose="outer repository subtree",
            ttl_seconds=60,
            metadata=outer_metadata,
        )

        with self.assertRaises(resources.ResourceConflict) as raised:
            resources.acquire_resources(
                f"lane:{'2' * 32}",
                [child],
                purpose="nested repository child",
                ttl_seconds=60,
                metadata=nested_metadata,
            )
        self.assertEqual(parent, raised.exception.resource_key)

    def test_work_lane_conflict_check_rejects_metadata_digest_drift(self) -> None:
        repository = self.root / "repo"
        parent = f"path:{repository / 'src'}"
        child = f"path:{repository / 'src' / 'module.py'}"
        lane_id = "3" * 32
        metadata = self.work_lane_metadata(
            repository, target=self.root / "lane-drift", lane_id=lane_id
        )
        resources.acquire_resources(
            f"lane:{lane_id}",
            [parent],
            purpose="lane metadata drift fixture",
            ttl_seconds=60,
            metadata=metadata,
        )
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET metadata_sha256=? WHERE resource_key=?",
                ("0" * 64, parent),
            )
            connection.commit()

        with self.assertRaises(resources.ResourceConflict) as raised:
            resources.acquire_resources(
                "owner-exact", [child], purpose="descendant", ttl_seconds=60
            )
        self.assertEqual(parent, raised.exception.resource_key)

    def test_work_lane_conflict_check_rejects_malformed_metadata(self) -> None:
        repository = self.root / "repo"
        parent = f"path:{repository / 'src'}"
        child = f"path:{repository / 'src' / 'module.py'}"
        lane_id = "4" * 32
        metadata = self.work_lane_metadata(
            repository, target=self.root / "lane-invalid", lane_id=lane_id
        )
        resources.acquire_resources(
            f"lane:{lane_id}",
            [parent],
            purpose="lane malformed metadata fixture",
            ttl_seconds=60,
            metadata=metadata,
        )
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET metadata_json=? WHERE resource_key=?",
                ("{", parent),
            )
            connection.commit()

        with self.assertRaisesRegex(RuntimeError, "resource lease metadata is invalid"):
            resources.acquire_resources(
                "owner-exact", [child], purpose="descendant", ttl_seconds=60
            )

    def test_work_lane_scope_conflicts_with_exact_descendant_path(self) -> None:
        repository = self.root / "repo"
        parent = f"path:{repository / 'src'}"
        child = f"path:{repository / 'src' / 'module.py'}"
        lane_metadata = self.work_lane_metadata(
            repository, target=self.root / "lane", lane_id="d" * 32
        )

        resources.acquire_resources(
            f"lane:{'d' * 32}",
            [parent],
            purpose="lane subtree",
            ttl_seconds=60,
            metadata=lane_metadata,
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "owner-exact", [child], purpose="exact child", ttl_seconds=60
            )

        resources.release_resources(f"lane:{'d' * 32}", [parent])
        resources.acquire_resources(
            "owner-exact", [child], purpose="exact child", ttl_seconds=60
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                f"lane:{'d' * 32}",
                [parent],
                purpose="lane subtree",
                ttl_seconds=60,
                metadata=lane_metadata,
            )

    def test_user_systemd_fence_blocks_work_lane_parent_scope(self) -> None:
        repository = self.root / "repo"
        unit = "demo.service"
        service_key = f"service:user-systemd:{unit}"
        fragment_path = repository / "units" / unit
        fragment_key = f"path:{fragment_path}"
        fence_owner = "operator:user-systemd-fence-parent-scope"
        lease = resources.acquire_resources(
            fence_owner,
            [service_key, fragment_key],
            purpose="uncertain unit mutation",
            ttl_seconds=120,
            metadata={"unit": unit, "action": "restart"},
        )
        fence = resources.prepare_user_systemd_uncertainty_fence(
            fence_owner,
            [service_key, fragment_key],
            expected_leases=lease["leases"],
            unit=unit,
            action="restart",
        )
        resources.release_resources(
            fence_owner,
            [service_key, fragment_key],
            expected_leases=lease["leases"],
        )

        lane_id = "9" * 32
        parent_key = f"path:{fragment_path.parent}"
        lane_metadata = self.work_lane_metadata(
            repository, target=self.root / "lane-fence-parent", lane_id=lane_id
        )
        with self.assertRaises(resources.ResourceUncertaintyConflict) as raised:
            resources.acquire_resources(
                f"lane:{lane_id}",
                [parent_key],
                purpose="lane parent scope must respect durable fence",
                ttl_seconds=60,
                metadata=lane_metadata,
            )
        self.assertEqual(fragment_key, raised.exception.resource_key)
        active = resources.user_systemd_uncertainty_status([fragment_key])
        self.assertIsNotNone(active)
        self.assertEqual(fence["fence_id"], active["fence_id"])

    def test_user_systemd_unit_file_live_scope_blocks_config_child_writer(self) -> None:
        repository = self.root / "repo"
        unit = "demo.service"
        service_key = f"service:user-systemd:{unit}"
        fragment_path = self.root / "vendor" / "systemd" / "user" / unit
        fragment_key = f"path:{fragment_path}"
        config_root = repository / "xdg" / "systemd" / "user"
        config_key = f"path:{config_root}"
        owner = "operator:user-systemd-enable-live"
        resources.acquire_resources(
            owner,
            [service_key, fragment_key, config_key],
            purpose="live unit-file enable scope",
            ttl_seconds=120,
            metadata={
                "unit": unit,
                "action": "enable",
                "unit_file_config_root": str(config_root),
            },
        )

        child_key = f"path:{config_root / 'default.target.wants' / unit}"
        with self.assertRaises(resources.ResourceConflict) as raised:
            resources.acquire_resources(
                "ordinary-config-child-writer",
                [child_key],
                purpose="must not overlap live unit-file mutation",
                ttl_seconds=60,
            )
        self.assertEqual(config_key, raised.exception.resource_key)

    def test_existing_config_child_writer_blocks_user_systemd_unit_file_scope(self) -> None:
        repository = self.root / "repo"
        unit = "demo.service"
        service_key = f"service:user-systemd:{unit}"
        fragment_path = self.root / "vendor" / "systemd" / "user" / unit
        fragment_key = f"path:{fragment_path}"
        config_root = repository / "xdg" / "systemd" / "user"
        config_key = f"path:{config_root}"
        child_key = f"path:{config_root / 'default.target.wants' / unit}"
        child_lease = resources.acquire_resources(
            "ordinary-config-child-before-enable",
            [child_key],
            purpose="existing config child writer",
            ttl_seconds=60,
        )

        with self.assertRaises(resources.ResourceConflict) as raised:
            resources.acquire_resources(
                "operator:user-systemd-enable-after-child",
                [service_key, fragment_key, config_key],
                purpose="enable must respect existing child writer",
                ttl_seconds=120,
                metadata={
                    "unit": unit,
                    "action": "enable",
                    "unit_file_config_root": str(config_root),
                },
            )
        self.assertEqual(child_key, raised.exception.resource_key)
        resources.release_resources(
            child_lease["owner_id"],
            [child_key],
            expected_leases=child_lease["leases"],
        )

    def test_non_unit_file_fence_rejects_second_path_authority(self) -> None:
        unit = "demo.service"
        service_key = f"service:user-systemd:{unit}"
        first_path = f"path:{self.root / 'one' / unit}"
        second_path = f"path:{self.root / 'two' / unit}"
        owner = "operator:user-systemd-restart-authority-bound"
        keys = [service_key, first_path, second_path]
        lease = resources.acquire_resources(
            owner,
            keys,
            purpose="restart authority bound",
            ttl_seconds=120,
            metadata={"unit": unit, "action": "restart"},
        )
        with self.assertRaisesRegex(ValueError, "unsupported authority keys"):
            resources.prepare_user_systemd_uncertainty_fence(
                owner,
                keys,
                expected_leases=lease["leases"],
                unit=unit,
                action="restart",
            )
        resources.release_resources(
            owner,
            keys,
            expected_leases=lease["leases"],
        )

    def test_user_systemd_unit_file_fence_blocks_config_child_writer(self) -> None:
        repository = self.root / "repo"
        unit = "demo.service"
        service_key = f"service:user-systemd:{unit}"
        fragment_path = self.root / "vendor" / "systemd" / "user" / unit
        fragment_key = f"path:{fragment_path}"
        config_root = repository / "xdg" / "systemd" / "user"
        config_key = f"path:{config_root}"
        owner = "operator:user-systemd-disable-fence"
        keys = [service_key, fragment_key, config_key]
        lease = resources.acquire_resources(
            owner,
            keys,
            purpose="uncertain unit-file disable",
            ttl_seconds=120,
            metadata={
                "unit": unit,
                "action": "disable",
                "unit_file_config_root": str(config_root),
            },
        )
        fence = resources.prepare_user_systemd_uncertainty_fence(
            owner,
            keys,
            expected_leases=lease["leases"],
            unit=unit,
            action="disable",
        )
        resources.release_resources(
            owner,
            keys,
            expected_leases=lease["leases"],
        )

        child_key = f"path:{config_root / 'default.target.wants' / unit}"
        with self.assertRaises(resources.ResourceUncertaintyConflict) as raised:
            resources.acquire_resources(
                "ordinary-config-child-after-lease",
                [child_key],
                purpose="durable unit-file fence owns config subtree",
                ttl_seconds=60,
            )
        self.assertEqual(config_key, raised.exception.resource_key)
        active = resources.user_systemd_uncertainty_status([service_key])
        self.assertIsNotNone(active)
        self.assertEqual(fence["fence_id"], active["fence_id"])
        self.assertIn(config_key, active["resource_keys"])

    def test_user_systemd_unit_file_fence_blocks_work_lane_parent_scope(self) -> None:
        repository = self.root / "repo"
        unit = "demo.service"
        service_key = f"service:user-systemd:{unit}"
        fragment_path = self.root / "vendor" / "systemd" / "user" / unit
        fragment_key = f"path:{fragment_path}"
        config_root = repository / "xdg" / "systemd" / "user"
        config_key = f"path:{config_root}"
        owner = "operator:user-systemd-enable-fence-lane"
        keys = [service_key, fragment_key, config_key]
        lease = resources.acquire_resources(
            owner,
            keys,
            purpose="uncertain unit-file enable",
            ttl_seconds=120,
            metadata={
                "unit": unit,
                "action": "enable",
                "unit_file_config_root": str(config_root),
            },
        )
        resources.prepare_user_systemd_uncertainty_fence(
            owner,
            keys,
            expected_leases=lease["leases"],
            unit=unit,
            action="enable",
        )
        resources.release_resources(
            owner,
            keys,
            expected_leases=lease["leases"],
        )

        lane_id = "8" * 32
        parent_key = f"path:{config_root.parent}"
        lane_metadata = self.work_lane_metadata(
            repository,
            target=self.root / "lane-unit-file-parent",
            lane_id=lane_id,
        )
        with self.assertRaises(resources.ResourceUncertaintyConflict) as raised:
            resources.acquire_resources(
                f"lane:{lane_id}",
                [parent_key],
                purpose="lane parent scope must respect unit-file fence",
                ttl_seconds=60,
                metadata=lane_metadata,
            )
        self.assertEqual(config_key, raised.exception.resource_key)

    def test_cleared_user_systemd_fence_moves_out_of_active_scan(self) -> None:
        unit = "grabowski-cleared-fence-history.service"
        service_key = f"service:user-systemd:{unit}"
        owner = "operator:user-systemd-cleared-history"
        lease = resources.acquire_resources(
            owner,
            [service_key],
            purpose="cleared fence history fixture",
            ttl_seconds=120,
            metadata={"unit": unit, "action": "restart"},
        )
        fence = resources.prepare_user_systemd_uncertainty_fence(
            owner,
            [service_key],
            expected_leases=lease["leases"],
            unit=unit,
            action="restart",
        )
        resources.release_resources(
            owner,
            [service_key],
            expected_leases=lease["leases"],
        )

        cleared = resources.clear_user_systemd_uncertainty_fence(
            fence["fence_id"],
            outcome="terminal_readback",
            evidence_sha256="c" * 64,
        )

        self.assertIsNone(
            resources.user_systemd_uncertainty_status([service_key])
        )
        with resources._database() as connection:
            active = connection.execute(
                "SELECT key FROM metadata WHERE key GLOB ?",
                (f"{resources.USER_SYSTEMD_UNCERTAINTY_METADATA_PREFIX}*",),
            ).fetchall()
            history = connection.execute(
                "SELECT key FROM metadata WHERE key GLOB ?",
                (f"{resources.USER_SYSTEMD_UNCERTAINTY_HISTORY_METADATA_PREFIX}*",),
            ).fetchall()
        self.assertEqual(active, [])
        self.assertEqual(
            [resources._user_systemd_uncertainty_history_metadata_key(fence["fence_id"])],
            [str(row[0]) for row in history],
        )
        replay = resources.clear_user_systemd_uncertainty_fence(
            fence["fence_id"],
            outcome="terminal_readback",
            evidence_sha256="c" * 64,
        )
        self.assertEqual(cleared, replay)

        replacement = resources.acquire_resources(
            "operator:user-systemd-after-clear",
            [service_key],
            purpose="active scan ignores cleared history",
            ttl_seconds=60,
        )
        resources.release_resources(
            replacement["owner_id"],
            [service_key],
            expected_leases=replacement["leases"],
        )

    def test_user_systemd_fence_does_not_redefine_exact_path_identity(self) -> None:
        repository = self.root / "repo"
        unit = "demo.service"
        service_key = f"service:user-systemd:{unit}"
        fragment_key = f"path:{repository / 'units' / unit}"
        fence_owner = "operator:user-systemd-fence-exact-path"
        lease = resources.acquire_resources(
            fence_owner,
            [service_key, fragment_key],
            purpose="uncertain unit mutation",
            ttl_seconds=120,
            metadata={"unit": unit, "action": "restart"},
        )
        resources.prepare_user_systemd_uncertainty_fence(
            fence_owner,
            [service_key, fragment_key],
            expected_leases=lease["leases"],
            unit=unit,
            action="restart",
        )
        resources.release_resources(
            fence_owner,
            [service_key, fragment_key],
            expected_leases=lease["leases"],
        )

        parent_key = f"path:{repository / 'units'}"
        acquired = resources.acquire_resources(
            "owner-exact-parent",
            [parent_key],
            purpose="exact parent remains exact outside Work Lane scope",
            ttl_seconds=60,
        )
        self.assertEqual(parent_key, acquired["leases"][0]["resource_key"])

    def test_same_owner_may_hold_nested_work_lane_paths(self) -> None:
        repository = self.root / "repo"
        parent = f"path:{repository / 'src'}"
        child = f"path:{repository / 'src' / 'module.py'}"
        lane_metadata = self.work_lane_metadata(
            repository, target=self.root / "lane", lane_id="e" * 32
        )

        result = resources.acquire_resources(
            f"lane:{'e' * 32}",
            [parent, child],
            purpose="one lane owner",
            ttl_seconds=60,
            metadata=lane_metadata,
        )

        self.assertEqual(
            [parent, child], [item["resource_key"] for item in result["leases"]]
        )

    def test_normalizes_top_level_operation_resource_keys(self) -> None:
        key = (
            "operation:bug-fix:"
            "lane-6a6ba53c457c8191b71efd721ebf8df6:"
            "repo-heimgewebe-grabowski:pr-560:"
            f"head-{'a' * 40}:diff-{'b' * 64}:stage-review"
        )

        self.assertEqual(key, resources.normalize_resource_key(key))
        embedded = (
            f"repo:{self.root}/grabowski:operation:bug-fix:"
            "lane-6a6ba53c457c8191b71efd721ebf8df6"
        )
        self.assertEqual(embedded, resources.normalize_resource_key(embedded))
        self.assertNotEqual(key, resources.normalize_resource_key(embedded))

        invalid = (
            "operation:bug-fix",
            "operation:bug-fix:",
            "operation:bug-fix::lane-example",
            "operation:bug fix:lane-example",
            "operation:-bug-fix:lane-example",
        )
        for candidate in invalid:
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    resources.normalize_resource_key(candidate)

        with self.assertRaisesRegex(ValueError, "too large"):
            resources.normalize_resource_key(
                "operation:bug-fix:" + "a" * 4090
            )

    def test_operation_resource_leases_conflict_only_on_exact_identity(self) -> None:
        first = (
            "operation:bug-fix:lane-a:repo-grabowski:"
            "head-aaaaaaaa:stage-review"
        )
        second = (
            "operation:bug-fix:lane-b:repo-grabowski:"
            "head-aaaaaaaa:stage-review"
        )

        resources.acquire_resources(
            "owner-a", [first], purpose="first operation", ttl_seconds=60
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "owner-b", [first], purpose="duplicate operation", ttl_seconds=60
            )
        resources.acquire_resources(
            "owner-b", [second], purpose="disjoint operation", ttl_seconds=60
        )

        scoped = "operation:bug-fix:lane-c:repo-grabowski:stage-review"
        with self.assertRaisesRegex(
            ValueError, "do not accept repository scope manifests"
        ):
            resources.acquire_resources(
                "owner-c",
                [scoped],
                purpose="operation may not inherit repository authority",
                ttl_seconds=60,
                metadata={
                    "scope_manifest": self.scope_manifest(
                        self.root / "grabowski",
                        name="operation-scope",
                        path=self.root / "grabowski" / "src" / "example.py",
                    ),
                    "scope_manifest_complete": True,
                },
            )

        with sqlite3.connect(self.database) as connection:
            rows = connection.execute(
                "SELECT resource_key, owner_id FROM leases "
                "WHERE resource_key LIKE 'operation:%' ORDER BY resource_key"
            ).fetchall()
        self.assertEqual([(first, "owner-a"), (second, "owner-b")], rows)

    def test_count_resources_uses_complete_aggregate_and_owner_filter(self) -> None:
        resources.acquire_resources(
            "owner-a", ["port:9222"], purpose="first", ttl_seconds=60
        )
        resources.acquire_resources(
            "owner-b", ["port:9223"], purpose="second", ttl_seconds=60
        )

        self.assertEqual(2, resources.count_resources())
        self.assertEqual(1, resources.count_resources(owner_id="owner-a"))
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=0 WHERE owner_id=?",
                ("owner-b",),
            )
            connection.commit()
        self.assertEqual(1, resources.count_resources())
        self.assertEqual(2, resources.count_resources(include_expired=True))

    def test_exact_batch_inspection_uses_one_store_snapshot(self) -> None:
        first_key = "component:batch-inspection-first"
        second_key = "component:batch-inspection-second"
        resources.acquire_resources(
            "owner-a", [first_key], purpose="batch first", ttl_seconds=60
        )
        resources.acquire_resources(
            "owner-b", [second_key], purpose="batch second", ttl_seconds=60
        )

        with patch.object(resources, "_database", wraps=resources._database) as database:
            observed = resources.inspect_resources(
                [second_key, first_key, first_key]
            )
        self.assertEqual(database.call_count, 1)
        self.assertEqual(sorted(observed), [first_key, second_key])
        self.assertEqual(observed[first_key]["owner_id"], "owner-a")
        self.assertEqual(observed[second_key]["owner_id"], "owner-b")
        self.assertEqual(resources.inspect_resources([]), {})
        with self.assertRaisesRegex(ValueError, "sequence"):
            resources.inspect_resources(first_key)
        with self.assertRaisesRegex(ValueError, "128"):
            resources.inspect_resources(
                [f"component:batch-overflow-{index}" for index in range(129)]
            )

    def test_exact_batch_inspection_uses_current_lease_boundary(self) -> None:
        key = "component:batch-liveness-boundary"
        with patch.object(resources, "_now", return_value=100):
            acquired = resources.acquire_resources(
                "owner-a", [key], purpose="batch boundary", ttl_seconds=30
            )
        with patch.object(resources, "_now", return_value=129):
            self.assertEqual(resources.inspect_resources([key])[key], acquired["leases"][0])
        with patch.object(resources, "_now", return_value=130):
            self.assertEqual(resources.inspect_resources([key]), {})

    def test_current_readers_share_expiry_boundary_and_preserve_history(self) -> None:
        key = "component:lease-liveness-boundary"
        with patch.object(resources, "_now", return_value=100):
            acquired = resources.acquire_resources(
                "owner-a", [key], purpose="boundary", ttl_seconds=30
            )
        lease = acquired["leases"][0]
        self.assertEqual(lease["expires_at_unix"], 130)

        with patch.object(resources, "_now", return_value=129):
            self.assertEqual(resources.inspect_resource(key), lease)
            self.assertEqual(resources.list_resources(), [lease])
            self.assertEqual(resources.count_resources(), 1)

        with patch.object(resources, "_now", return_value=130):
            self.assertIsNone(resources.inspect_resource(key))
            self.assertEqual(resources.list_resources(), [])
            self.assertEqual(resources.count_resources(), 0)
            self.assertEqual(resources.list_resources(include_expired=True), [lease])
            self.assertEqual(resources.count_resources(include_expired=True), 1)
            # Strict READ_ONLY may legitimately refuse the live writer's
            # WAL/SHM sidecars. Read a quiescent copy rather than loosening
            # the production filesystem-write guard just for this assertion.
            quiescent = self.root / "expired-public-read.sqlite3"
            source = sqlite3.connect(self.database)
            replica = sqlite3.connect(quiescent)
            try:
                source.backup(replica)
                self.assertEqual(
                    replica.execute("PRAGMA journal_mode=DELETE").fetchone()[0],
                    "delete",
                )
            finally:
                replica.close()
                source.close()
            self.assertFalse(Path(str(quiescent) + "-wal").exists())
            self.assertFalse(Path(str(quiescent) + "-shm").exists())
            with (
                patch.object(resources, "RESOURCE_DB", quiescent),
                patch.object(resources.operator, "_require_operator_capability"),
            ):
                public = resources.grabowski_resource_inspect(key)
            self.assertEqual(public, {"resource_key": key, "lease": None})

    def test_malformed_expiry_never_grants_current_authority(self) -> None:
        key = "component:lease-liveness-malformed"
        with patch.object(resources, "_now", return_value=100):
            resources.acquire_resources(
                "owner-a", [key], purpose="malformed fixture", ttl_seconds=30
            )
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=? WHERE resource_key=?",
                ("not-a-timestamp", key),
            )
            connection.commit()

        with patch.object(resources, "_now", return_value=110):
            self.assertIsNone(resources.inspect_resource(key))
            self.assertEqual(resources.list_resources(), [])
            self.assertEqual(resources.count_resources(), 0)
        self.assertEqual(resources.count_resources(include_expired=True), 1)

    def test_atomic_conflict_does_not_partially_acquire(self) -> None:
        resources.acquire_resources(
            "owner-a", ["port:9222"], purpose="browser", ttl_seconds=60
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "owner-b", ["port:9223", "port:9222"],
                purpose="conflict", ttl_seconds=60,
            )
        self.assertIsNone(resources.inspect_resource("port:9223"))
        self.assertEqual(resources.inspect_resource("port:9222")["owner_id"], "owner-a")

    def test_generic_acquire_refuses_unbound_github_merge_gates_atomically(self) -> None:
        # A manually reserved gate with metadata={} poisoned unrelated repository
        # operations: the merge-conflict reader failed closed before comparing
        # repositories. Only the typed merge-guard path may persist this key.
        gate = f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}"
        other = "component:unrelated-acquisition"
        for metadata in (
            None,
            {},
            {"merge_guard": {"base_branch": "main", "head_branch": "feat/work"}},
        ):
            with self.subTest(metadata=metadata):
                with self.assertRaisesRegex(
                    PermissionError, "require acquire_merge_guard_resources"
                ):
                    resources.acquire_resources(
                        "operator:manual-merge-gate",
                        [other, gate],
                        purpose="unsafe manual merge reservation",
                        ttl_seconds=60,
                        metadata=metadata,
                    )
                self.assertIsNone(resources.inspect_resource(gate))
                self.assertIsNone(resources.inspect_resource(other))

    def test_merge_guard_snapshots_existing_owner_leases_and_releases_only_guard_keys(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "owned.py"
        existing_path = f"path:{changed_path}"
        existing_main = f"service:github-main:{REPOSITORY_ID}"
        resources.acquire_resources(
            "task-owner",
            [existing_path, existing_main],
            purpose="active task resources",
            ttl_seconds=120,
        )
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        result = resources.acquire_merge_guard_resources(
            "captain-merge:guard-1",
            "task-owner",
            keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="atomic merge guard",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        self.assertEqual([existing_path, existing_main], [
            item["resource_key"] for item in result["observed_leases"]
        ])
        self.assertEqual(
            sorted(set(keys) - {existing_main}), result["held_resource_keys"]
        )
        self.assertEqual([str(changed_path)], result["changed_paths"])
        resources.release_resources(
            "captain-merge:guard-1", result["held_resource_keys"]
        )
        self.assertEqual("task-owner", resources.inspect_resource(existing_path)["owner_id"])
        self.assertEqual("task-owner", resources.inspect_resource(existing_main)["owner_id"])
        self.assertEqual([existing_path, existing_main], [
            item["resource_key"] for item in resources.list_resources()
        ])

    def test_delegated_merge_guard_rejects_same_owner_lease_added_after_signing(self) -> None:
        repository = self.root / "repo-delegated-growth"
        repository.mkdir()
        task_id = "a" * 24
        task_owner = f"task:{task_id}"
        existing_main = f"service:github-main:{REPOSITORY_ID}"
        resources.acquire_resources(
            task_owner,
            [existing_main],
            purpose="signed task lease",
            ttl_seconds=120,
            metadata={"task_id": task_id},
        )
        delegated_task = resources.task_lease_delegation_evidence(
            task_owner, task_id, [existing_main]
        )
        extra_repo = f"repo:{repository}"
        resources.acquire_resources(
            task_owner,
            [extra_repo],
            purpose="late task lease",
            ttl_seconds=120,
            metadata={"task_id": task_id},
        )
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            existing_main,
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]

        with self.assertRaises(resources.ResourceConflict) as raised:
            resources.acquire_merge_guard_resources(
                "captain-merge:delegated-growth",
                task_owner,
                keys,
                repository=str(repository),
                changed_paths=[str(repository / "src" / "target.py")],
                purpose="atomic delegated merge guard",
                ttl_seconds=60,
                metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "diff_sha256": "b" * 64,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
                delegated_task=delegated_task,
            )

        self.assertEqual(extra_repo, raised.exception.resource_key)

    def test_task_terminalization_and_merge_adoption_are_serialized(self) -> None:
        repository = self.root / "repo-task-authority-race"
        repository.mkdir()
        task_id = "c" * 24
        task_owner = f"task:{task_id}"
        task_key = f"service:github-main:{REPOSITORY_ID}"
        resources.acquire_resources(
            task_owner,
            [task_key],
            purpose="task merge authority",
            ttl_seconds=120,
            metadata={"task_id": task_id, "attempt": 1},
        )
        delegated = resources.task_lease_delegation_evidence(
            task_owner, task_id, [task_key]
        )
        guard_keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            task_key,
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        guard_owner = "captain-merge:task-authority-race"
        guard = resources.acquire_merge_guard_resources(
            guard_owner,
            task_owner,
            guard_keys,
            repository=str(repository),
            changed_paths=[str(repository / "src" / "target.py")],
            purpose="task authority race guard",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
            delegated_task=delegated,
        )
        self.assertEqual(
            task_id, guard["task_authority_adoption"]["task_id"]
        )
        self.assertLessEqual(
            guard["task_authority_adoption"]["expires_at_unix"],
            delegated["minimum_expires_at_unix"],
        )
        projection = {
            "task_id": task_id,
            "state": "completed",
            "updated_at_unix": int(time.time()),
            "launcher_json": "{}",
            "last_observation_json": "{}",
            "unit": f"grabowski-task-{task_id}-a1.service",
            "authoritative_unit": f"grabowski-task-{task_id}-a1.service",
            "attempt": 1,
        }
        with self.assertRaises(resources.ResourceConflict):
            resources.begin_task_terminalization(
                task_id,
                1,
                task_owner,
                "completed",
                [task_key],
                task_projection=projection,
                observation_sha256="d" * 64,
            )
        resources.release_resources(
            guard_owner, guard["held_resource_keys"]
        )
        resources.release_task_authority_adoption(guard_owner, task_id)

        transition = resources.begin_task_terminalization(
            task_id,
            1,
            task_owner,
            "completed",
            [task_key],
            task_projection=projection,
            observation_sha256="d" * 64,
        )
        self.assertEqual("leases_revoked", transition["phase"])
        with self.assertRaisesRegex(ValueError, "terminalized"):
            resources.acquire_merge_guard_resources(
                "captain-merge:task-authority-race-late",
                task_owner,
                guard_keys,
                repository=str(repository),
                changed_paths=[str(repository / "src" / "target.py")],
                purpose="late task authority race guard",
                ttl_seconds=60,
                metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "diff_sha256": "b" * 64,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
                delegated_task=delegated,
            )

    def test_pending_terminalization_keyset_page_is_indexed_and_high_water_bound(self) -> None:
        initial = [
            self._pending_terminalization(
                format(index + 1, "024x"),
                prepared_at_unix=100 + index,
            )
            for index in range(6)
        ]
        first = resources.pending_task_terminalizations(limit=2)
        self.assertEqual(2, first["examined"])
        self.assertFalse(first["cycle_completed"])
        self.assertEqual(
            [item["task_id"] for item in initial[:2]],
            [item["task_id"] for item in first["terminalizations"]],
        )

        self._pending_terminalization("a" * 24, prepared_at_unix=99)
        self._pending_terminalization("b" * 24, prepared_at_unix=200)
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "DELETE FROM task_terminalizations WHERE task_id=?",
                (initial[2]["task_id"],),
            )
            connection.commit()

        pages = [first]
        while not pages[-1]["cycle_completed"]:
            pages.append(
                resources.pending_task_terminalizations(
                    limit=2,
                    cursor=pages[-1]["cursor_after"],
                    high_water=pages[-1]["high_water"],
                )
            )
        scanned = {
            item["task_id"]
            for page in pages
            for item in page["terminalizations"]
        }
        self.assertNotIn("a" * 24, scanned)
        self.assertNotIn("b" * 24, scanned)
        self.assertNotIn(initial[2]["task_id"], scanned)
        self.assertEqual(
            {initial[0]["task_id"], initial[1]["task_id"]}
            | {item["task_id"] for item in initial[3:]},
            scanned,
        )
        self.assertTrue(all(page["examined"] <= 2 for page in pages))
        self.assertEqual(
            {tuple(first["high_water"])},
            {tuple(page["high_water"]) for page in pages},
        )

        with sqlite3.connect(self.database) as connection:
            plan = list(
                connection.execute(
                    "EXPLAIN QUERY PLAN "
                    "SELECT * FROM task_terminalizations "
                    "WHERE phase='leases_revoked' "
                    "AND (prepared_at_unix > ? OR "
                    "(prepared_at_unix = ? AND task_id > ?)) "
                    "ORDER BY prepared_at_unix, task_id LIMIT ?",
                    (0, 0, "0" * 24, 3),
                )
            )
        self.assertIn(
            "task_terminalizations_pending_idx",
            " ".join(str(row) for row in plan),
        )

    def test_pending_terminalization_rejects_cursor_after_high_water(self) -> None:
        with self.subTest("later timestamp"):
            with self.assertRaisesRegex(
                ValueError,
                "cursor cannot be greater than high_water",
            ):
                resources.pending_task_terminalizations(
                    limit=1,
                    cursor=(101, "0" * 24),
                    high_water=(100, "f" * 24),
                )
        with self.subTest("same timestamp later task id"):
            with self.assertRaisesRegex(
                ValueError,
                "cursor cannot be greater than high_water",
            ):
                resources.pending_task_terminalizations(
                    limit=1,
                    cursor=(100, "b" * 24),
                    high_water=(100, "a" * 24),
                )

    def test_pending_terminalization_cursor_equal_to_high_water_completes(self) -> None:
        boundary = (100, "a" * 24)
        page = resources.pending_task_terminalizations(
            limit=1,
            cursor=boundary,
            high_water=boundary,
        )
        self.assertEqual(0, page["examined"])
        self.assertTrue(page["cycle_completed"])
        self.assertEqual(boundary, page["high_water"])
        self.assertIsNone(page["cursor_after"])

    def test_pending_terminalization_deleted_high_water_completes_truthfully(self) -> None:
        first = self._pending_terminalization(
            "1" * 24,
            prepared_at_unix=100,
        )
        high_water = self._pending_terminalization(
            "2" * 24,
            prepared_at_unix=101,
        )
        page = resources.pending_task_terminalizations(limit=1)
        self.assertFalse(page["cycle_completed"])
        self.assertEqual(first["task_id"], page["terminalizations"][0]["task_id"])
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "DELETE FROM task_terminalizations WHERE task_id=?",
                (high_water["task_id"],),
            )
            connection.commit()
        completed = resources.pending_task_terminalizations(
            limit=1,
            cursor=page["cursor_after"],
            high_water=page["high_water"],
        )
        self.assertEqual(0, completed["examined"])
        self.assertTrue(completed["cycle_completed"])
        self.assertEqual(page["high_water"], completed["high_water"])

    def test_merge_guard_preserves_owner_repo_lease_and_blocks_only_changed_paths(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        repo_key = f"repo:{repository}"
        changed_path = repository / "src" / "target.py"
        resources.acquire_resources(
            "task-owner", [repo_key], purpose="active task repo", ttl_seconds=120
        )
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        result = resources.acquire_merge_guard_resources(
            "captain-merge:guard-2",
            "task-owner",
            keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="atomic merge guard",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        self.assertEqual([repo_key], [
            item["resource_key"] for item in result["observed_leases"]
        ])
        self.assertEqual(sorted(keys), result["held_resource_keys"])
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "task-owner",
                [f"path:{changed_path}"],
                purpose="late overlapping same-owner write",
                ttl_seconds=60,
            )
        disjoint_key = f"path:{repository / 'src' / 'disjoint.py'}"
        disjoint = resources.acquire_resources(
            "task-owner",
            [disjoint_key],
            purpose="late disjoint same-owner write",
            ttl_seconds=60,
        )
        self.assertEqual(disjoint_key, disjoint["leases"][0]["resource_key"])
        resources.release_resources(
            "captain-merge:guard-2", result["held_resource_keys"]
        )
        self.assertEqual("task-owner", resources.inspect_resource(repo_key)["owner_id"])

    def test_merge_guard_allows_foreign_disjoint_paths_but_blocks_late_overlap(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        foreign_path = f"path:{repository / 'src' / 'foreign.py'}"
        resources.acquire_resources(
            "foreign-owner", [foreign_path], purpose="disjoint task", ttl_seconds=120
        )
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        result = resources.acquire_merge_guard_resources(
            "captain-merge:guard-3",
            "task-owner",
            keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="atomic merge guard",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        self.assertEqual([], result["observed_leases"])
        self.assertEqual("foreign-owner", resources.inspect_resource(foreign_path)["owner_id"])
        second_disjoint = f"path:{repository / 'docs' / 'other.md'}"
        acquired = resources.acquire_resources(
            "another-owner",
            [second_disjoint],
            purpose="another disjoint task",
            ttl_seconds=60,
        )
        self.assertEqual(second_disjoint, acquired["leases"][0]["resource_key"])
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "another-owner",
                [f"path:{repository / 'src'}"],
                purpose="late directory overlap",
                ttl_seconds=60,
            )
        resources.release_resources(
            "captain-merge:guard-3", result["held_resource_keys"]
        )

    def test_active_merge_guard_requires_complete_mutating_scope_for_disjoint_work(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        disjoint_path = repository / "docs" / "other.md"
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        guard = resources.acquire_merge_guard_resources(
            "captain-merge:scope-guard",
            "task-owner",
            keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="atomic merge guard",
            ttl_seconds=60,
            metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
        )
        scope = self.scope_manifest(
            repository, name="disjoint", path=disjoint_path
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "foreign-scope",
                [f"path:{disjoint_path}"],
                purpose="unattested disjoint scope",
                ttl_seconds=60,
                metadata={"scope_manifest": scope},
            )
        accepted = resources.acquire_resources(
            "foreign-scope",
            [f"path:{disjoint_path}"],
            purpose="attested disjoint scope",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
        )
        self.assertEqual(
            f"path:{disjoint_path}", accepted["leases"][0]["resource_key"]
        )
        resources.release_resources(
            "captain-merge:scope-guard", guard["held_resource_keys"]
        )

    def test_merge_guard_blocks_preexisting_unattested_foreign_scope(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        disjoint_path = repository / "docs" / "other.md"
        scope = self.scope_manifest(
            repository, name="preexisting", path=disjoint_path
        )
        resources.acquire_resources(
            "foreign-scope",
            [f"path:{disjoint_path}"],
            purpose="preexisting unattested scope",
            ttl_seconds=60,
            metadata={"scope_manifest": scope},
        )
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_merge_guard_resources(
                "captain-merge:scope-guard-2",
                "task-owner",
                keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="atomic merge guard",
                ttl_seconds=60,
                metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
            )

    def test_merge_guard_rejects_tampered_preexisting_foreign_scope_metadata(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        scope = {
            "schema_version": 1,
            "repository": str(repository),
            "task_id": "TASK-FOREIGN-TAMPER",
            "base_head": "0" * 40,
            "head": "a" * 40,
            "branch": "feat/foreign-tamper",
            "worktree": str(self.root / "worktrees" / "foreign-tamper"),
            "effects": ["write"],
            "paths": [],
            "components": ["preexisting-foreign-scope"],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        resource_key = "component:preexisting-foreign-scope"
        resources.acquire_resources(
            "foreign-owner",
            [resource_key],
            purpose="preexisting foreign scoped writer",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
        )
        with resources._database() as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?",
                (resource_key,),
            ).fetchone()
            self.assertIsNotNone(row)
            metadata = json.loads(row["metadata_json"])
            metadata["scope_manifest"]["repository"] = str(self.root / "other-repo")
            connection.execute(
                "UPDATE leases SET metadata_json=? WHERE resource_key=?",
                (resources._canonical_json(metadata), resource_key),
            )
            connection.commit()
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_merge_guard_resources(
                "captain-merge:tampered-foreign-scope",
                "task-owner",
                keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="atomic merge guard",
                ttl_seconds=60,
                metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
            )
        self.assertIsNone(
            resources.inspect_resource(
                f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}"
            )
        )

    def test_merge_guard_rejects_tampered_preexisting_owner_scope_metadata(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        scope = {
            "schema_version": 1,
            "repository": str(repository),
            "task_id": "TASK-OWNER-TAMPER",
            "base_head": "0" * 40,
            "head": "a" * 40,
            "branch": "feat/owner-tamper",
            "worktree": str(self.root / "worktrees" / "owner-tamper"),
            "effects": ["write"],
            "paths": [],
            "components": ["preexisting-owner-scope"],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
        resource_key = "component:preexisting-owner-scope"
        resources.acquire_resources(
            "task-owner",
            [resource_key],
            purpose="preexisting owner scoped writer",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
        )
        with resources._database() as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?",
                (resource_key,),
            ).fetchone()
            self.assertIsNotNone(row)
            metadata = json.loads(row["metadata_json"])
            metadata["scope_manifest"]["repository"] = str(self.root / "other-repo")
            connection.execute(
                "UPDATE leases SET metadata_json=? WHERE resource_key=?",
                (resources._canonical_json(metadata), resource_key),
            )
            connection.commit()
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_merge_guard_resources(
                "captain-merge:tampered-owner-scope",
                "task-owner",
                keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="atomic merge guard",
                ttl_seconds=60,
                metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
            )
        self.assertIsNone(
            resources.inspect_resource(
                f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}"
            )
        )

    def test_merge_guard_rejects_foreign_repo_or_changed_path_lease(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        resources.acquire_resources(
            "foreign-owner",
            [f"path:{changed_path}"],
            purpose="overlapping task",
            ttl_seconds=120,
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_merge_guard_resources(
                "captain-merge:guard-4",
                "task-owner",
                keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="atomic merge guard",
                ttl_seconds=60,
                metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
            )
        resources.release_resources(
            "foreign-owner", [f"path:{changed_path}"]
        )
        resources.acquire_resources(
            "foreign-owner",
            [f"repo:{repository}"],
            purpose="broad repository task",
            ttl_seconds=120,
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_merge_guard_resources(
                "captain-merge:guard-5",
                "task-owner",
                keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="atomic merge guard",
                ttl_seconds=60,
                metadata={
                    "merge_guard": {
                        "head_sha": "a" * 40,
                        "base_branch": "main",
                        "head_branch": "feat/work",
                    }
                },
            )

    def test_merge_guard_binds_repository_paths_containing_scope_markers(self) -> None:
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        metadata = {
            "merge_guard": {
                "head_sha": "a" * 40,
                "base_branch": "main",
                "head_branch": "feat/work",
            }
        }
        for marker_name in ("branch", "operation"):
            with self.subTest(marker=marker_name, direction="existing-lease"):
                self.database.unlink(missing_ok=True)
                repository = self.root / f"repo:{marker_name}:literal"
                repository.mkdir(exist_ok=True)
                changed_path = repository / "src" / "target.py"
                repo_key = f"repo:{repository}"
                resources.acquire_resources(
                    "foreign-owner",
                    [repo_key],
                    purpose="broad repository task",
                    ttl_seconds=120,
                )
                with self.assertRaises(resources.ResourceConflict):
                    resources.acquire_merge_guard_resources(
                        f"captain-merge:{marker_name}-path-existing",
                        "task-owner",
                        keys,
                        repository=str(repository),
                        changed_paths=[str(changed_path)],
                        purpose="atomic merge guard",
                        ttl_seconds=60,
                        metadata=metadata,
                    )

            with self.subTest(marker=marker_name, direction="late-lease"):
                self.database.unlink(missing_ok=True)
                repository = self.root / f"repo:{marker_name}:literal"
                changed_path = repository / "src" / "target.py"
                repo_key = f"repo:{repository}"
                guard = resources.acquire_merge_guard_resources(
                    f"captain-merge:{marker_name}-path-active",
                    "task-owner",
                    keys,
                    repository=str(repository),
                    changed_paths=[str(changed_path)],
                    purpose="atomic merge guard",
                    ttl_seconds=60,
                    metadata=metadata,
                )
                with self.assertRaises(resources.ResourceConflict):
                    resources.acquire_resources(
                        "late-owner",
                        [repo_key],
                        purpose="late broad repository task",
                        ttl_seconds=60,
                    )
                resources.release_resources(
                    f"captain-merge:{marker_name}-path-active",
                    guard["held_resource_keys"],
                )

    def test_merge_guard_binds_base_and_head_branch_leases(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        metadata = {
            "merge_guard": {
                "head_sha": "a" * 40,
                "base_branch": "main",
                "head_branch": "feat/work",
            }
        }
        for branch in ("main", "feat/work"):
            with self.subTest(branch=branch):
                self.database.unlink(missing_ok=True)
                branch_key = f"repo:{repository}:branch:{branch}"
                resources.acquire_resources(
                    "foreign-owner",
                    [branch_key],
                    purpose="foreign branch writer",
                    ttl_seconds=60,
                )
                with self.assertRaises(resources.ResourceConflict):
                    resources.acquire_merge_guard_resources(
                        "captain-merge:branch-guard",
                        "task-owner",
                        keys,
                        repository=str(repository),
                        changed_paths=[str(changed_path)],
                        purpose="atomic merge guard",
                        ttl_seconds=60,
                        metadata=metadata,
                    )

        self.database.unlink(missing_ok=True)
        unrelated_key = f"repo:{repository}:branch:feat/unrelated"
        resources.acquire_resources(
            "foreign-owner",
            [unrelated_key],
            purpose="unrelated branch writer",
            ttl_seconds=60,
        )
        guard = resources.acquire_merge_guard_resources(
            "captain-merge:branch-guard-disjoint",
            "task-owner",
            keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="atomic merge guard",
            ttl_seconds=60,
            metadata=metadata,
        )
        self.assertEqual([], guard["observed_leases"])
        resources.release_resources(
            "captain-merge:branch-guard-disjoint", guard["held_resource_keys"]
        )
        self.assertEqual(
            "foreign-owner", resources.inspect_resource(unrelated_key)["owner_id"]
        )

    def test_operation_scope_contract_is_fail_closed_and_publication_identity_bound(self) -> None:
        repository = self.root / "operation-contract-repo"
        repository.mkdir()
        push_key = f"repo:{repository}:operation:branch-publish:lane-a"
        contract = self.operation_scope(
            repository,
            push_key,
            branches=["feat/publish", "feat/publish"],
        )
        self.assertEqual("publication", contract["effect_class"])
        self.assertEqual("push", contract["operation_class"])
        self.assertEqual(["feat/publish"], contract["branches"])
        self.assertTrue(contract["scope_complete"])

        spoofed_key = f"repo:{repository}:operation:worktree-add:lane-a"
        with self.assertRaisesRegex(
            ValueError, "does not match the operation resource class"
        ):
            self.operation_scope(
                repository,
                spoofed_key,
                branches=["feat/publish"],
            )
        with self.assertRaisesRegex(ValueError, "must be complete"):
            self.operation_scope(
                repository,
                push_key,
                branches=["feat/publish"],
                scope_complete=False,
            )

        for effect_class, operation_class, suffix in (
            ("merge", "merge", "pr-merge:lane-a"),
            ("deploy", "deploy", "runtime-deploy:lane-a"),
            ("worktree_admin", "worktree-admin", "worktree-add:lane-a"),
            ("unknown", "unknown", "legacy:lane-a"),
        ):
            with self.subTest(effect_class=effect_class):
                key = f"repo:{repository}:operation:{suffix}"
                classified = self.operation_scope(
                    repository,
                    key,
                    effect_class=effect_class,
                    operation_class=operation_class,
                )
                self.assertEqual(effect_class, classified["effect_class"])
                self.assertEqual(operation_class, classified["operation_class"])
                self.assertEqual([], classified["branches"])
                self.assertEqual([], classified["pull_requests"])

    def test_merge_guard_allows_existing_disjoint_pr_publication_operation(self) -> None:
        repository = self.root / "existing-publication-repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        operation_key = (
            f"repo:{repository}:operation:pr-create-or-update:lane-a"
        )
        resources.acquire_resources(
            "foreign-publication-owner",
            [operation_key],
            purpose="disjoint PR publication",
            ttl_seconds=120,
            metadata={
                "operation_scope": self.operation_scope(
                    repository,
                    operation_key,
                    operation_class="pr-publication",
                    branches=["feat/unrelated"],
                    pull_requests=[99],
                )
            },
        )
        guard_keys = merge_guard.merge_guard_resource_keys(
            repository,
            repo_slug="heimgewebe/grabowski",
            pr_number=57,
            base="main",
            head="feat/work",
        )
        guard = resources.acquire_merge_guard_resources(
            "captain-merge:existing-publication",
            "task-owner",
            guard_keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="merge with disjoint publication",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "pull_request": 57,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        self.assertEqual([], guard["observed_leases"])
        self.assertEqual(1, len(guard["operation_nonconflicts"]))
        proof = guard["operation_nonconflicts"][0]
        self.assertEqual("existing-operation-to-merge", proof["direction"])
        self.assertEqual("pr-publication", proof["operation_class"])
        self.assertEqual([], proof["branch_overlap"])
        self.assertEqual([], proof["pull_request_overlap"])
        self.assertRegex(guard["operation_nonconflicts_sha256"], r"[0-9a-f]{64}\Z")
        self.assertEqual(
            "foreign-publication-owner",
            resources.inspect_resource(operation_key)["owner_id"],
        )
        resources.release_resources(
            "captain-merge:existing-publication", guard["held_resource_keys"]
        )

    def test_active_merge_guard_allows_late_disjoint_push_operation(self) -> None:
        repository = self.root / "late-publication-repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        guard_keys = merge_guard.merge_guard_resource_keys(
            repository,
            repo_slug="heimgewebe/grabowski",
            pr_number=57,
            base="main",
            head="feat/work",
        )
        guard = resources.acquire_merge_guard_resources(
            "captain-merge:late-publication",
            "task-owner",
            guard_keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="active merge",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "pull_request": 57,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        operation_key = f"repo:{repository}:operation:branch-publish:lane-a"
        acquired = resources.acquire_resources(
            "late-publication-owner",
            [operation_key],
            purpose="late disjoint push",
            ttl_seconds=60,
            metadata={
                "operation_scope": self.operation_scope(
                    repository,
                    operation_key,
                    branches=["feat/unrelated"],
                )
            },
        )
        self.assertEqual(1, len(acquired["merge_guard_nonconflicts"]))
        proof = acquired["merge_guard_nonconflicts"][0]
        self.assertEqual("late-operation-to-active-merge", proof["direction"])
        self.assertEqual("push", proof["operation_class"])
        self.assertEqual([], proof["branch_overlap"])
        self.assertEqual([], proof["pull_request_overlap"])
        resources.release_resources("late-publication-owner", [operation_key])
        resources.release_resources(
            "captain-merge:late-publication", guard["held_resource_keys"]
        )

    def test_late_disjoint_publication_persists_nonconflict_audit(self) -> None:
        repository = self.root / "late-publication-audit-repo"
        repository.mkdir()
        (repository / ".git").write_text(
            "gitdir: /tmp/late-publication-audit-repo\n", encoding="utf-8"
        )
        changed_path = repository / "src" / "target.py"
        guard_keys = merge_guard.merge_guard_resource_keys(
            repository,
            repo_slug="heimgewebe/grabowski",
            pr_number=57,
            base="main",
            head="feat/work",
        )
        guard = resources.acquire_merge_guard_resources(
            "captain-merge:late-publication-audit",
            "task-owner",
            guard_keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="active merge",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "pull_request": 57,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        operation_key = f"repo:{repository}:operation:branch-publish:lane-a"
        audit_log = self.root / "audit" / "write-audit.jsonl"
        audit_log.parent.mkdir(mode=0o700)
        with patch.object(
            resources.operator, "_require_operator_mutation"
        ), patch.object(resources.base, "AUDIT_LOG", audit_log):
            acquired = resources.grabowski_resource_acquire(
                "late-publication-audit-owner",
                [operation_key],
                "late disjoint push",
                60,
                {
                    "operation_scope": self.operation_scope(
                        repository,
                        operation_key,
                        branches=["feat/unrelated"],
                    )
                },
            )
        resources.release_resources(
            "late-publication-audit-owner", [operation_key]
        )

        self.assertIsNone(resources.inspect_resource(operation_key))
        audit_records = [
            json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()
        ]
        acquire_audit = next(
            record
            for record in audit_records
            if record["operation"] == "resource-acquire"
        )
        proofs = acquired["merge_guard_nonconflicts"]
        self.assertEqual(1, len(proofs))
        self.assertEqual(proofs, acquire_audit["merge_guard_nonconflicts"])
        self.assertEqual(
            hashlib.sha256(resources._canonical_json(proofs).encode("utf-8")).hexdigest(),
            acquire_audit["merge_guard_nonconflicts_sha256"],
        )
        resources.release_resources(
            "captain-merge:late-publication-audit", guard["held_resource_keys"]
        )

    def test_merge_guard_keeps_overlapping_and_nonpublication_operations_serialized(self) -> None:
        repository = self.root / "serialized-operation-repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        guard_keys = merge_guard.merge_guard_resource_keys(
            repository,
            repo_slug="heimgewebe/grabowski",
            pr_number=57,
            base="main",
            head="feat/work",
        )
        guard_metadata = {
            "merge_guard": {
                "head_sha": "a" * 40,
                "diff_sha256": "b" * 64,
                "pull_request": 57,
                "base_branch": "main",
                "head_branch": "feat/work",
            }
        }

        overlapping_key = f"repo:{repository}:operation:branch-publish:overlap"
        resources.acquire_resources(
            "overlap-owner",
            [overlapping_key],
            purpose="overlapping publication",
            ttl_seconds=60,
            metadata={
                "operation_scope": self.operation_scope(
                    repository,
                    overlapping_key,
                    branches=["feat/work"],
                )
            },
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_merge_guard_resources(
                "captain-merge:overlap-existing",
                "task-owner",
                guard_keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="must serialize overlapping publication",
                ttl_seconds=60,
                metadata=guard_metadata,
            )

        cases = (
            ("merge", "merge", "pr-merge:lane"),
            ("deploy", "deploy", "runtime-deploy:lane"),
            ("worktree_admin", "worktree-admin", "worktree-add:lane"),
            ("unknown", "unknown", "legacy:lane"),
        )
        for effect_class, operation_class, suffix in cases:
            with self.subTest(direction="existing", effect_class=effect_class):
                self.database.unlink(missing_ok=True)
                operation_key = f"repo:{repository}:operation:{suffix}"
                resources.acquire_resources(
                    "unsafe-owner",
                    [operation_key],
                    purpose="explicit unsafe operation",
                    ttl_seconds=60,
                    metadata={
                        "operation_scope": self.operation_scope(
                            repository,
                            operation_key,
                            effect_class=effect_class,
                            operation_class=operation_class,
                        )
                    },
                )
                with self.assertRaises(resources.ResourceConflict):
                    resources.acquire_merge_guard_resources(
                        f"captain-merge:unsafe-{effect_class}",
                        "task-owner",
                        guard_keys,
                        repository=str(repository),
                        changed_paths=[str(changed_path)],
                        purpose="unsafe operation remains serialized",
                        ttl_seconds=60,
                        metadata=guard_metadata,
                    )

        self.database.unlink(missing_ok=True)
        active = resources.acquire_merge_guard_resources(
            "captain-merge:late-overlap",
            "task-owner",
            guard_keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="active merge for overlap",
            ttl_seconds=60,
            metadata=guard_metadata,
        )
        late_overlap = f"repo:{repository}:operation:pr-create-or-update:late-overlap"
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "late-overlap-owner",
                [late_overlap],
                purpose="late overlapping PR publication",
                ttl_seconds=60,
                metadata={
                    "operation_scope": self.operation_scope(
                        repository,
                        late_overlap,
                        operation_class="pr-publication",
                        pull_requests=[57],
                    )
                },
            )
        for effect_class, operation_class, suffix in cases:
            with self.subTest(direction="late", effect_class=effect_class):
                late_key = f"repo:{repository}:operation:{suffix}:late"
                with self.assertRaises(resources.ResourceConflict):
                    resources.acquire_resources(
                        f"late-{effect_class}-owner",
                        [late_key],
                        purpose="late unsafe operation remains serialized",
                        ttl_seconds=60,
                        metadata={
                            "operation_scope": self.operation_scope(
                                repository,
                                late_key,
                                effect_class=effect_class,
                                operation_class=operation_class,
                            )
                        },
                    )

        legacy_publication = f"repo:{repository}:operation:branch-publish:legacy"
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "legacy-owner",
                [legacy_publication],
                purpose="legacy publication without scope metadata",
                ttl_seconds=60,
            )
        resources.release_resources(
            "captain-merge:late-overlap", active["held_resource_keys"]
        )

        self.database.unlink(missing_ok=True)
        legacy_guard_metadata = {
            "merge_guard": {
                "head_sha": "a" * 40,
                "diff_sha256": "b" * 64,
                "base_branch": "main",
                "head_branch": "feat/work",
            }
        }
        legacy_guard = resources.acquire_merge_guard_resources(
            "captain-merge:legacy-no-pr",
            "task-owner",
            guard_keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="legacy merge without PR binding",
            ttl_seconds=60,
            metadata=legacy_guard_metadata,
        )
        late_pr = f"repo:{repository}:operation:pr-create-or-update:legacy-guard"
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "late-pr-owner",
                [late_pr],
                purpose="PR publication requires exact merge PR identity",
                ttl_seconds=60,
                metadata={
                    "operation_scope": self.operation_scope(
                        repository,
                        late_pr,
                        operation_class="pr-publication",
                        branches=["feat/unrelated"],
                        pull_requests=[99],
                    )
                },
            )
        resources.release_resources(
            "captain-merge:legacy-no-pr", legacy_guard["held_resource_keys"]
        )

    def test_active_merge_guard_blocks_relevant_branch_and_repo_operation_leases(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        guard = resources.acquire_merge_guard_resources(
            "captain-merge:active-branch-guard",
            "task-owner",
            keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="atomic merge guard",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        for resource_key in (
            f"repo:{repository}:branch:main",
            f"repo:{repository}:branch:feat/work",
            f"repo:{repository}:operation:worktree-add:test",
        ):
            with self.subTest(resource_key=resource_key):
                with self.assertRaises(resources.ResourceConflict):
                    resources.acquire_resources(
                        "late-owner",
                        [resource_key],
                        purpose="late relevant repository mutation",
                        ttl_seconds=60,
                    )
        unrelated_key = f"repo:{repository}:branch:feat/unrelated"
        accepted = resources.acquire_resources(
            "late-owner",
            [unrelated_key],
            purpose="late unrelated branch mutation",
            ttl_seconds=60,
        )
        self.assertEqual(unrelated_key, accepted["leases"][0]["resource_key"])
        resources.release_resources(
            "captain-merge:active-branch-guard", guard["held_resource_keys"]
        )

    def test_active_merge_guard_with_tampered_effect_key_binding_fails_closed(self) -> None:
        repository = self.root / "repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{WORK_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]
        resources.acquire_merge_guard_resources(
            "captain-merge:tamper-guard",
            "task-owner",
            keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="atomic merge guard",
            ttl_seconds=60,
            metadata={
                "merge_guard": {
                    "head_sha": "a" * 40,
                    "base_branch": "main",
                    "head_branch": "feat/work",
                }
            },
        )
        gate = f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}"
        with resources._database() as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (gate,)
            ).fetchone()
            self.assertIsNotNone(row)
            metadata = json.loads(row["metadata_json"])
            metadata["merge_guard"]["effect_resource_keys_sha256"] = "0" * 64
            connection.execute(
                "UPDATE leases SET metadata_json=? WHERE resource_key=?",
                (resources._canonical_json(metadata), gate),
            )
            connection.commit()
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "late-owner",
                ["component:unrelated-but-cooperating"],
                purpose="must not proceed past tampered outer metadata",
                ttl_seconds=60,
            )
        _, tampered_metadata_sha256 = resources._metadata(metadata)
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET metadata_sha256=? WHERE resource_key=?",
                (tampered_metadata_sha256, gate),
            )
            connection.commit()
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "late-owner",
                ["component:still-unrelated-but-cooperating"],
                purpose="must not proceed past invalid inner effect binding",
                ttl_seconds=60,
            )

    def test_expired_lease_is_reclaimed(self) -> None:
        resources.acquire_resources(
            "owner-a", ["service:test.service"], purpose="first", ttl_seconds=60
        )
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=? WHERE resource_key=?",
                (int(time.time()) - 1, "service:test.service"),
            )
            connection.commit()
        result = resources.acquire_resources(
            "owner-b", ["service:test.service"], purpose="second", ttl_seconds=60
        )
        self.assertEqual(result["leases"][0]["owner_id"], "owner-b")
        self.assertEqual(result["reclaimed"][0]["previous_owner_id"], "owner-a")

    def test_public_acquire_audits_compact_reclamation_evidence(self) -> None:
        key = "service:reclamation-audit.service"
        audit_log = self.root / "audit" / "write-audit.jsonl"
        audit_log.parent.mkdir(mode=0o700)
        with patch.object(
            resources.operator, "_require_operator_mutation"
        ), patch.object(resources.base, "AUDIT_LOG", audit_log):
            resources.grabowski_resource_acquire(
                "owner-a", [key], "first", 60
            )
        expired_at = int(time.time()) - 1
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=? WHERE resource_key=?",
                (expired_at, key),
            )
            connection.commit()
        with patch.object(
            resources.operator, "_require_operator_mutation"
        ), patch.object(resources.base, "AUDIT_LOG", audit_log):
            result = resources.grabowski_resource_acquire(
                "owner-b", [key], "second", 60
            )

        audit_records = [
            json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()
        ]
        acquire_records = [
            record for record in audit_records if record["operation"] == "resource-acquire"
        ]
        self.assertNotIn("reclamation_evidence", acquire_records[0])
        acquire_audit = acquire_records[-1]
        self.assertEqual(result["reclaimed"][0]["resource_key"], key)
        self.assertEqual(acquire_audit["resource_keys"], [key])
        self.assertEqual(acquire_audit["reclaimed_count"], 1)
        self.assertEqual(
            acquire_audit["reclamation_evidence"],
            [
                {
                    "resource_index": 0,
                    "previous_owner_id": "owner-a",
                    "previous_expires_at_unix": expired_at,
                }
            ],
        )
        self.assertNotIn("resource_key", acquire_audit["reclamation_evidence"][0])

    def _bureau_pr_release_fixture(self):
        run_id = "BUR-RUN-20261211T060000Z-0123456789"
        owner = "bureau-run:" + run_id
        claim = "a" * 64
        publication = "b" * 64
        keys = ["component:pr-release-a", "component:pr-release-b"]
        resources.acquire_resources(
            owner, keys, purpose="isolated PR retirement fixture",
            metadata={"run_id": run_id, "claim_intent_sha256": claim},
        )
        snapshots = [resources.inspect_resource(key) for key in keys]
        return run_id, owner, claim, publication, keys, snapshots

    def test_expired_retired_pr_case_is_exact_bounded_and_fenced(self):
        run = "BUR-RUN-20261211T060000Z-0123456789"
        owner = "bureau-run:" + run
        claim, publication = "a" * 64, "b" * 64
        keys = ["component:retired-test"]
        reservations = [{"resource_id": "repo.example", "mode": "write"}]
        resources.acquire_resources(
            owner, keys, purpose="isolated PR retirement fixture",
            metadata={"run_id": run, "claim_intent_sha256": claim},
        )
        last = resources._release_lease_snapshot(resources.inspect_resource(keys[0]))
        first = dict(last, acquired_at_unix=11, updated_at_unix=11, expires_at_unix=12)
        stamp = last["expires_at_unix"] + 1

        def release(origin=first, rows=reservations):
            return resources.release_bureau_pr_owner(
                run, keys, claim_intent_sha256=claim, publication_sha256=publication,
                expected_leases=[last], original_leases=[origin], retired_reservations=rows,
            )

        import hashlib
        value = ["retired-pr-expiry-v1", run, claim, publication, [first], [last], reservations]
        case = hashlib.sha256(resources._canonical_json(value).encode()).hexdigest()
        with patch.object(resources, "_now", return_value=stamp), patch.object(
            resources, "_RETIRED_EXPIRY_END", stamp + 1,
        ):
            with self.assertRaisesRegex(RuntimeError, "generation chain"):
                release()
            with patch.object(resources, "_RETIRED_EXPIRY_CASE", case):
                for invalid in (stamp - 1, stamp + 1):
                    with patch.object(resources, "_now", return_value=invalid):
                        with self.assertRaisesRegex(RuntimeError, "generation chain"):
                            release()
                for rows in (None, [], reservations * 2):
                    with self.assertRaisesRegex(RuntimeError, "generation chain"):
                        release(rows=rows)
                with self.assertRaisesRegex(RuntimeError, "generation chain"):
                    release(dict(first, metadata_sha256="d" * 64))
                self.assertIsNone(resources.read_bureau_pr_owner_release(run))
                receipt = release()
        self.assertEqual(receipt["unproven_history_expiry"], case)
        self.assertNotIn("reentries", receipt)
        with self.assertRaises(PermissionError):
            resources.acquire_resources(owner, keys, purpose="no resurrection")
        resources.acquire_resources("operator:successor", keys, purpose="successor")
        self.assertEqual(receipt, release(rows=None))
        self.assertEqual("operator:successor", resources.inspect_resource(keys[0])["owner_id"])

    def test_expired_pr_owner_two_atomic_reentries_and_reply_loss(self):
        run, owner, claim, publication, keys, original = self._bureau_pr_release_fixture()
        previous = original
        for _ in range(2):
            with patch.object(resources, "_now", return_value=previous[0]["expires_at_unix"] + 1):
                previous = resources.acquire_resources(
                    owner, keys, purpose="isolated PR retirement fixture",
                    metadata={"run_id": run, "claim_intent_sha256": claim},
                )["leases"]
        def release(origin, latest):
            return resources.release_bureau_pr_owner(
                run, keys, claim_intent_sha256=claim, publication_sha256=publication,
                expected_leases=latest, original_leases=origin,
            )
        invalid = [dict(x, acquired_at_unix=x["acquired_at_unix"] - 1) for x in original]
        with self.assertRaisesRegex(RuntimeError, "generation chain"):
            release(invalid, previous)
        self.assertIsNone(resources.read_bureau_pr_owner_release(run))
        with patch.object(resources, "_now", return_value=previous[0]["updated_at_unix"] + 1):
            receipt = release(original, previous)
            self.assertEqual(receipt, release(original, original))
        self.assertEqual(receipt, resources.read_bureau_pr_owner_release(run))
        for first, last in zip(original, previous, strict=True):
            links = receipt["reentries"][first["resource_key"]]
            self.assertEqual(2, len(links))
            self.assertTrue(resources._pr_continuity(first, last, links))
            self.assertFalse(resources._pr_continuity(first, last, links[1:]))
            self.assertFalse(resources._pr_continuity(first, last, links[:-1]))
            self.assertFalse(resources._pr_continuity(first, last, links[::-1]))
            self.assertFalse(resources._pr_continuity(first, dict(last, owner_id="foreign"), links))

    def test_pr_reentry_rejects_scope_change(self):
        run, owner, claim, publication, keys, original = self._bureau_pr_release_fixture()
        with patch.object(resources, "_now", return_value=original[0]["expires_at_unix"] + 1):
            current = resources.acquire_resources(
                owner, keys, purpose="isolated PR retirement fixture",
                metadata={"run_id": run, "claim_intent_sha256": claim, "task_id": "changed"},
            )["leases"]
            with self.assertRaisesRegex(RuntimeError, "generation chain"):
                resources.release_bureau_pr_owner(
                    run, keys, claim_intent_sha256=claim, publication_sha256=publication,
                    expected_leases=current, original_leases=original,
                )
            self.assertEqual(2, len(resources.list_resources(owner_id=owner)))
            self.assertIsNone(resources.read_bureau_pr_owner_release(run))

    def test_bureau_pr_owner_release_is_atomic_and_replays_after_lost_reply(self):
        run_id, owner, claim, publication, keys, snapshots = (
            self._bureau_pr_release_fixture()
        )

        def release():
            return resources.release_bureau_pr_owner(
                run_id, keys, claim_intent_sha256=claim,
                publication_sha256=publication, expected_leases=snapshots,
            )

        receipt = release()
        self.assertTrue(receipt["release_confirmed"])
        self.assertEqual(keys, receipt["resource_keys"])
        self.assertEqual([], resources.list_resources(owner_id=owner))
        # A foreign successor may use a released key; replay never deletes it.
        resources.acquire_resources("operator:successor", [keys[0]], purpose="successor")
        self.assertEqual(receipt, release())
        self.assertEqual("operator:successor", resources.inspect_resource(keys[0])["owner_id"])
        with self.assertRaisesRegex(PermissionError, "retired Bureau PR owner"):
            resources.acquire_resources(owner, [keys[1]], purpose="forbidden reentry")
        with self.assertRaisesRegex(RuntimeError, "replay binding drift"):
            resources.release_bureau_pr_owner(
                run_id, keys, claim_intent_sha256=claim,
                publication_sha256="c" * 64, expected_leases=snapshots,
            )

    def test_bureau_pr_owner_release_receipt_readback(self):
        run_id, owner, claim, publication, keys, snapshots = (
            self._bureau_pr_release_fixture()
        )
        self.assertIsNone(resources.read_bureau_pr_owner_release(run_id))
        receipt = resources.release_bureau_pr_owner(
            run_id, keys, claim_intent_sha256=claim,
            publication_sha256=publication, expected_leases=snapshots,
        )
        self.assertEqual(receipt, resources.read_bureau_pr_owner_release(run_id))
        self.assertEqual([], resources.list_resources(owner_id=owner))

    def test_bureau_pr_owner_release_blocks_additional_owner_guards(self):
        run_id, owner, claim, publication, keys, snapshots = (
            self._bureau_pr_release_fixture()
        )
        extra = "component:pr-release-inflight-effect"
        resources.acquire_resources(
            owner, [extra], purpose="isolated additional owner guard",
            metadata={"run_id": run_id, "claim_intent_sha256": claim},
        )

        def release():
            return resources.release_bureau_pr_owner(
                run_id, keys, claim_intent_sha256=claim,
                publication_sha256=publication, expected_leases=snapshots,
            )

        with self.assertRaisesRegex(RuntimeError, "additional guards"):
            release()
        self.assertEqual(3, len(resources.list_resources(owner_id=owner)))
        resources.release_resources(owner, [extra])
        self.assertTrue(release()["release_confirmed"])

    def test_bureau_pr_release_serializes_native_delegated_captain_guard(self):
        repository = self.root / "pr-retirement-repo"
        repository.mkdir()
        changed_path = repository / "src" / "changed.py"
        run_id = "BUR-RUN-20261211T060001Z-0123456789"
        owner = "bureau-run:" + run_id
        claim = "a" * 64
        publication = "b" * 64
        keys = [f"path:{changed_path}"]
        resources.acquire_resources(
            owner, keys, purpose="original Bureau writer",
            metadata={"run_id": run_id, "claim_intent_sha256": claim},
        )
        delegation = {
            **resources.bureau_run_lease_delegation_evidence(owner),
            "delegation_sha256": "d" * 64,
        }
        guard_owner = "captain-merge:pr-retirement-delegated"
        guard_keys = [
            f"component:github-repository:{REPOSITORY_ID}",
            f"component:github-branch:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"service:github-main:{REPOSITORY_ID}",
            f"service:github-pr:{REPOSITORY_ID}:57",
            f"gate:github-merge:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
            f"deployment:github:{REPOSITORY_ID}:{MAIN_BRANCH_ID}",
        ]

        def guard():
            return resources.acquire_merge_guard_resources(
                guard_owner, owner, guard_keys, repository=str(repository),
                changed_paths=[str(changed_path)], purpose="actual delegated guard",
                metadata={"merge_guard": {
                    "head_sha": "a" * 40, "diff_sha256": "b" * 64,
                    "base_branch": "main", "head_branch": "feat/work",
                }},
                delegated_bureau=delegation,
            )

        def release():
            return resources.release_bureau_pr_owner(
                run_id, keys, claim_intent_sha256=claim,
                publication_sha256=publication,
                expected_leases=delegation["lease_snapshots"],
            )

        acquired = guard()
        original = resources.inspect_resource(keys[0])
        with self.assertRaises(resources.ResourceConflict):
            release()
        self.assertEqual(original, resources.inspect_resource(keys[0]))
        self.assertIsNone(resources.read_bureau_pr_owner_release(run_id))
        self.assertEqual(
            sorted(acquired["held_resource_keys"]),
            sorted(row["resource_key"] for row in resources.list_resources(owner_id=guard_owner)),
        )
        resources.release_resources(guard_owner, acquired["held_resource_keys"])
        receipt = release()
        self.assertTrue(receipt["release_confirmed"])
        self.assertEqual(receipt, release())
        # A previously signed delegation cannot acquire another guard.
        with self.assertRaisesRegex(PermissionError, "retired Bureau PR owner"):
            guard()
        self.assertEqual([], resources.list_resources(owner_id=guard_owner))

    def test_bureau_pr_release_fence_blocks_legacy_sql_writer(self):
        run_id, owner, claim, publication, keys, snapshots = self._bureau_pr_release_fixture()
        receipt = resources.release_bureau_pr_owner(
            run_id, keys, claim_intent_sha256=claim,
            publication_sha256=publication, expected_leases=snapshots,
        )
        successor = "operator:pr-retirement-successor"
        resources.acquire_resources(successor, [keys[0]], purpose="unrelated writer")
        # Model the schema-3 SQL used by a previous binary. The persisted
        # native constraint is independent of the current Python checks.
        with sqlite3.connect(self.database) as connection:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "retired Bureau PR owner"):
                connection.execute(
                    "UPDATE leases SET owner_id=? WHERE resource_key=?", (owner, keys[0]),
                )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "retired Bureau PR owner"):
                connection.execute(
                    "INSERT INTO leases SELECT ?,?,purpose,acquired_at_unix,updated_at_unix,"
                    "expires_at_unix,metadata_sha256,metadata_json,reclaimed_from_owner "
                    "FROM leases WHERE resource_key=?", (keys[1], owner, keys[0]),
                )
        self.assertEqual(receipt, resources.read_bureau_pr_owner_release(run_id))
        self.assertEqual(successor, resources.inspect_resource(keys[0])["owner_id"])
        self.assertIsNone(resources.inspect_resource(keys[1]))


    def test_bureau_pr_owner_release_rejects_missing_or_changed_original(self):
        run_id, owner, claim, publication, keys, snapshots = (
            self._bureau_pr_release_fixture()
        )
        resources.renew_resources(owner, [keys[0]], ttl_seconds=7200)

        def release():
            return resources.release_bureau_pr_owner(
                run_id, keys, claim_intent_sha256=claim,
                publication_sha256=publication, expected_leases=snapshots,
            )

        with self.assertRaisesRegex(RuntimeError, "snapshot changed"):
            release()
        self.assertEqual(2, len(resources.list_resources(owner_id=owner)))
        resources.release_resources(owner, [keys[0]])
        with self.assertRaisesRegex(RuntimeError, "owner set changed"):
            release()
        self.assertIsNotNone(resources.inspect_resource(keys[1]))


    def test_release_is_owner_bound_and_force_is_explicit(self) -> None:
        resources.acquire_resources("owner-a", ["display:9"], purpose="gui", ttl_seconds=60)
        with self.assertRaises(PermissionError):
            resources.release_resources("owner-b", ["display:9"])
        forced = resources.release_resources("owner-b", ["display:9"], force=True)
        self.assertEqual(len(forced["released"]), 1)
        self.assertIsNone(resources.inspect_resource("display:9"))

    def test_renew_requires_live_owned_lease(self) -> None:
        resources.acquire_resources(
            "owner-a", ["repo:/tmp/repo"], purpose="git", ttl_seconds=60
        )
        renewed = resources.renew_resources(
            "owner-a", ["repo:/tmp/repo"], ttl_seconds=120
        )
        self.assertGreater(renewed["leases"][0]["expires_at_unix"], int(time.time()) + 60)
        with self.assertRaises(PermissionError):
            resources.renew_resources("owner-b", ["repo:/tmp/repo"])

    def test_missing_renew_uses_typed_reacquisition_signal(self) -> None:
        with self.assertRaisesRegex(
            resources.ResourceLeaseMissing, "Unknown resource lease"
        ):
            resources.renew_resources(
                "owner-a", ["component:typed-missing"], ttl_seconds=60
            )

    def test_expired_renew_uses_typed_reacquisition_signal(self) -> None:
        key = "component:typed-expiry"
        with patch.object(resources, "_now", return_value=100):
            resources.acquire_resources(
                "owner-a", [key], purpose="typed expiry", ttl_seconds=30
            )
        with patch.object(resources, "_now", return_value=130):
            with self.assertRaisesRegex(
                resources.ResourceLeaseExpired, "Resource lease has expired"
            ):
                resources.renew_resources("owner-a", [key], ttl_seconds=60)

    def test_work_lane_renewed_lease_restore_is_exact_and_aba_safe(self) -> None:
        owner = "lane:" + "f" * 32
        keys = ["component:renew-restore-a", "component:renew-restore-b"]
        with patch.object(resources, "_now", return_value=100):
            original = resources.acquire_resources(
                owner, keys, purpose="restore fixture", ttl_seconds=60,
            )["leases"]
            foreign = resources.acquire_resources(
                "operator:restore-foreign", ["component:restore-foreign"],
                purpose="foreign", ttl_seconds=600,
            )["leases"][0]
        original_snapshots = [
            resources._release_lease_snapshot(row) for row in original
        ]
        with patch.object(resources, "_now", return_value=110):
            renewed = resources.renew_resources(
                owner, keys, ttl_seconds=900,
                expected_leases=original_snapshots,
            )["leases"]
        renewed_snapshots = [
            resources._release_lease_snapshot(row) for row in renewed
        ]
        self.assertNotEqual(original_snapshots, renewed_snapshots)
        with patch.object(resources, "_now", return_value=111):
            restoration = resources.restore_renewed_work_lane_leases(
                owner, keys,
                expected_renewed_leases=renewed_snapshots,
                original_leases=original_snapshots,
            )
        self.assertTrue(restoration["snapshot_guarded"])
        self.assertEqual(original, restoration["restored"])
        with patch.object(resources, "_now", return_value=111):
            self.assertEqual(original, resources.list_resources(owner_id=owner))
            self.assertEqual(foreign, resources.inspect_resource("component:restore-foreign"))
        with patch.object(resources, "_now", return_value=112):
            renewed_again = resources.renew_resources(
                owner, keys, ttl_seconds=900,
                expected_leases=original_snapshots,
            )["leases"]
        with patch.object(resources, "_now", return_value=115):
            newer = resources.renew_resources(
                owner, keys, ttl_seconds=900,
                expected_leases=[
                    resources._release_lease_snapshot(row) for row in renewed_again
                ],
            )["leases"]
            with self.assertRaisesRegex(RuntimeError, "generation changed"):
                resources.restore_renewed_work_lane_leases(
                    owner, keys,
                    expected_renewed_leases=[
                        resources._release_lease_snapshot(row) for row in renewed_again
                    ],
                    original_leases=original_snapshots,
                )
        with patch.object(resources, "_now", return_value=115):
            self.assertEqual(newer, resources.list_resources(owner_id=owner))
        with self.assertRaisesRegex(PermissionError, "lane owner"):
            resources.restore_renewed_work_lane_leases(
                "operator:restore-foreign", keys,
                expected_renewed_leases=renewed_snapshots,
                original_leases=original_snapshots,
            )

    def test_work_lane_preserved_generation_is_not_renewed_across_batches(self) -> None:
        owner = "lane:" + "a" * 32
        key = "component:preserved-no-mutation"
        with patch.object(resources, "_now", return_value=100):
            original = resources.acquire_resources(
                owner, [key], purpose="stable lane", ttl_seconds=60,
            )
        with patch.object(resources, "_now", return_value=110):
            preserved = resources.acquire_resources(
                owner, [key], purpose="stable lane", ttl_seconds=900,
                _work_lane_no_renew_preserved=True,
            )
            observed = resources.inspect_resource(key)
        self.assertEqual([key], preserved["preserved"])
        self.assertEqual(original["leases"], preserved["leases"])
        self.assertEqual(original["leases"][0], observed)
        self.assertEqual(160, preserved["leases"][0]["expires_at_unix"])
        with self.assertRaisesRegex(PermissionError, "requires a lane owner"):
            resources.acquire_resources(
                "operator:not-a-lane", [key], purpose="stable lane",
                _work_lane_no_renew_preserved=True,
            )
        with self.assertRaisesRegex(ValueError, "must be boolean"):
            resources.acquire_resources(
                owner, [key], purpose="stable lane",
                _work_lane_no_renew_preserved=1,
            )

    def test_work_lane_same_second_lease_aba_requires_new_generation(self) -> None:
        owner = "lane:" + "c" * 32
        key = "component:same-second-aba"
        with patch.object(resources, "_now", return_value=100):
            first = resources.acquire_resources(
                owner, [key], purpose="same-second generation", ttl_seconds=120,
            )
            first_lease = first["leases"][0]
            released = resources.release_resources(
                owner, [key],
                expected_leases=[resources._release_lease_snapshot(first_lease)],
            )
            self.assertEqual([key], [lease["resource_key"] for lease in released["released"]])
            second = resources.acquire_resources(
                owner, [key], purpose="same-second generation", ttl_seconds=120,
            )
            second_lease = second["leases"][0]
            self.assertEqual(first_lease["acquired_at_unix"], second_lease["acquired_at_unix"])
            self.assertEqual(first_lease["expires_at_unix"], second_lease["expires_at_unix"])
            self.assertNotEqual(
                first_lease["metadata_sha256"], second_lease["metadata_sha256"],
                "same owner/second re-acquisition must have a fresh immutable generation",
            )
            preserved = resources.acquire_resources(
                owner, [key], purpose="same-second generation", ttl_seconds=300,
                _work_lane_no_renew_preserved=True,
            )
            self.assertEqual([key], preserved["preserved"])
            self.assertEqual(second["leases"], preserved["leases"])

    def test_owner_resource_keyset_inventory_is_complete_beyond_one_page(self) -> None:
        owner = "lane:" + "b" * 32
        keys = [f"component:keyset-{i:03d}" for i in range(70)]
        resources.acquire_resources(owner, keys[:64], purpose="owner keyset")
        resources.acquire_resources(owner, keys[64:], purpose="owner keyset")
        resources.acquire_resources(
            "operator:foreign-keyset", ["component:keyset-foreign"],
            purpose="foreign",
        )
        found = []
        cursor = None
        for expected_count in (32, 32, 6):
            kwargs = {"owner_id": owner, "limit": 32}
            if cursor is not None:
                kwargs["start_after_key"] = cursor
            page = resources.list_resources(**kwargs)
            self.assertEqual(expected_count, len(page))
            found.extend(item["resource_key"] for item in page)
            cursor = page[-1]["resource_key"]
        self.assertEqual(keys, found)
        self.assertEqual([], resources.list_resources(
            owner_id=owner, limit=32, start_after_key=cursor,
        ))
        with self.assertRaisesRegex(ValueError, "start_after_key"):
            resources.list_resources(owner_id=owner, start_after_key="bad\x00key")

    def test_owner_keyset_cursor_accepts_native_8192_byte_resource_key(self) -> None:
        owner = "operator:long-cursor-boundary"
        resources.acquire_resources(
            owner, ["component:long-cursor-present"], purpose="cursor bound test",
        )
        maximum = "path:/" + "x" * (8192 - len("path:/"))
        self.assertEqual(8192, len(maximum.encode("utf-8")))
        self.assertEqual([], resources.list_resources(
            owner_id=owner, start_after_key=maximum,
        ))
        with self.assertRaisesRegex(ValueError, "start_after_key"):
            resources.list_resources(owner_id=owner, start_after_key=maximum + "x")

    def test_live_same_owner_reentry_is_identity_bound_and_never_shortens(self) -> None:
        key = "component:same-owner-reentry"
        with patch.object(resources, "_now", return_value=100):
            first = resources.acquire_resources(
                "owner-a",
                [key],
                purpose="stable purpose",
                ttl_seconds=120,
                metadata={"scope": "stable"},
            )
        with patch.object(resources, "_now", return_value=110):
            second = resources.acquire_resources(
                "owner-a",
                [key],
                purpose="stable purpose",
                ttl_seconds=30,
                metadata={"scope": "stable"},
            )
        self.assertEqual(first["leases"][0]["acquired_at_unix"], 100)
        self.assertEqual(second["leases"][0]["acquired_at_unix"], 100)
        self.assertEqual(second["leases"][0]["updated_at_unix"], 100)
        self.assertEqual(second["leases"][0]["expires_at_unix"], 220)
        self.assertEqual(second["reclaimed"], [])

        with patch.object(resources, "_now", return_value=120):
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                resources.acquire_resources(
                    "owner-a",
                    [key],
                    purpose="different purpose",
                    ttl_seconds=60,
                    metadata={"scope": "stable"},
                )
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                resources.acquire_resources(
                    "owner-a",
                    [key],
                    purpose="stable purpose",
                    ttl_seconds=60,
                    metadata={"scope": "different"},
                )
        with patch.object(resources, "_now", return_value=120):
            self.assertEqual(resources.inspect_resource(key), second["leases"][0])

    def test_rebind_closes_connection_when_precondition_rejects_retained_traceback(self) -> None:
        # sqlite3.Connection.__exit__ does not close the connection. Holding
        # a traceback or sqlite handle must not keep WAL/SHM open after rebind.
        key = "component:rebind-close-connection"
        owner = "operator:rebind-close-connection"
        acquired = resources.acquire_resources(
            owner, [key], purpose="rebind connection close", metadata={}
        )
        snapshot = resources._release_lease_snapshot(acquired["leases"][0])
        original_database = resources._database
        opened: list[sqlite3.Connection] = []

        def record_open() -> sqlite3.Connection:
            connection = original_database()
            opened.append(connection)
            return connection

        def reject_before_commit() -> None:
            raise RuntimeError("synthetic precommit rejection")

        with patch.object(resources, "_database", side_effect=record_open):
            try:
                resources.rebind_same_owner_resources(
                    owner, [key],
                    purpose="rebind connection close",
                    ttl_seconds=3600,
                    metadata={},
                    expected_current_leases=[snapshot],
                    expected_original_leases=[snapshot],
                    _commit_precondition=reject_before_commit,
                )
            except RuntimeError as exc:
                held_exception = exc
            else:
                self.fail("synthetic precommit must reject")
        self.assertIn("synthetic precommit", str(held_exception))
        self.assertEqual(1, len(opened))
        for connection in opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")
        self.assertFalse(Path(str(self.database) + "-wal").exists())
        self.assertFalse(Path(str(self.database) + "-shm").exists())
        self.assertEqual(
            acquired["leases"][0]["resource_key"],
            resources.inspect_resource(key, read_only=True)["resource_key"],
        )

    def test_same_owner_rebind_restores_journaled_identity_after_expiry(self) -> None:
        key = "component:bureau-resume-rebind"
        owner = "bureau-run:BUR-RUN-20260803T112652Z-594b4414fc"
        original_metadata = {
            "task_id": "WELTGEWEBE-OS-V1-T065",
            "run_id": "BUR-RUN-20260803T112652Z-594b4414fc",
            "claim_intent_sha256": "d" * 64,
            "pickup_schema_version": 1,
            "pickup_group": "other",
        }
        with patch.object(resources, "_now", return_value=100):
            original = resources.acquire_resources(
                owner,
                [key],
                purpose="Bureau coordinated pickup original group other",
                ttl_seconds=30,
                metadata=original_metadata,
            )
        with patch.object(resources, "_now", return_value=140):
            drifted = resources.acquire_resources(
                owner,
                [key],
                purpose="Resume existing Bureau task without claim binding",
                ttl_seconds=120,
                metadata={"task_id": "WELTGEWEBE-OS-V1-T065"},
            )
        with patch.object(resources, "_now", return_value=150):
            rebound = resources.rebind_same_owner_resources(
                owner,
                [key],
                purpose="Bureau coordinated pickup original group other",
                ttl_seconds=180,
                metadata=original_metadata,
                expected_current_leases=[
                    resources._release_lease_snapshot(drifted["leases"][0])
                ],
                expected_original_leases=[
                    resources._release_lease_snapshot(original["leases"][0])
                ],
            )
        self.assertEqual(
            original["leases"][0]["metadata_sha256"],
            rebound["leases"][0]["metadata_sha256"],
        )
        self.assertEqual(
            "Bureau coordinated pickup original group other",
            rebound["leases"][0]["purpose"],
        )
        self.assertEqual(140, rebound["leases"][0]["acquired_at_unix"])
        self.assertEqual(330, rebound["leases"][0]["expires_at_unix"])

    def test_same_owner_rebind_preserves_server_work_admission_after_expiry(self) -> None:
        (self.root / ".git").mkdir()
        key = f"repo:{self.root}"
        scope = self.scope_manifest(
            self.root, name="server-admission-rebind", path=self.root
        )
        metadata = {
            "scope_manifest": scope,
            "scope_manifest_complete": True,
        }

        def assessor(**_kwargs: object) -> dict[str, object]:
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "blocker_codes": [],
                "blockers": [],
                "read_only": True,
            }

        with patch.object(resources, "_now", return_value=100):
            original = resources.acquire_resources(
                "owner-a",
                [key],
                purpose="stable server admission rebind",
                ttl_seconds=30,
                metadata=metadata,
                admission_assessor=assessor,
            )
        with resources._database() as connection:
            original_row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(original_row)
        original_persisted_metadata = json.loads(original_row["metadata_json"])
        self.assertIn("work_admission", original_persisted_metadata)

        original_snapshot = resources._release_lease_snapshot(original["leases"][0])
        with patch.object(resources, "_now", return_value=140):
            rebound = resources.rebind_same_owner_resources(
                "owner-a",
                [key],
                purpose="stable server admission rebind",
                ttl_seconds=60,
                metadata=metadata,
                expected_current_leases=[original_snapshot],
                expected_original_leases=[original_snapshot],
            )

        self.assertEqual(
            original["leases"][0]["metadata_sha256"],
            rebound["leases"][0]["metadata_sha256"],
        )
        with resources._database() as connection:
            rebound_row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(rebound_row)
        self.assertEqual(
            original_persisted_metadata, json.loads(rebound_row["metadata_json"])
        )

    def test_same_owner_rebind_rejects_drifted_server_work_admission(self) -> None:
        (self.root / ".git").mkdir()
        key = f"repo:{self.root}"
        scope = self.scope_manifest(
            self.root, name="drifted-server-admission-rebind", path=self.root
        )
        metadata = {
            "scope_manifest": scope,
            "scope_manifest_complete": True,
        }

        def assessor(**_kwargs: object) -> dict[str, object]:
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "blocker_codes": [],
                "blockers": [],
                "read_only": True,
            }

        with patch.object(resources, "_now", return_value=100):
            original = resources.acquire_resources(
                "owner-a",
                [key],
                purpose="stable drifted server admission rebind",
                ttl_seconds=30,
                metadata=metadata,
                admission_assessor=assessor,
            )
        original_snapshot = resources._release_lease_snapshot(original["leases"][0])
        with resources._database() as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
            self.assertIsNotNone(row)
            drifted_metadata = json.loads(row["metadata_json"])
            drifted_metadata["work_admission"] = dict(
                drifted_metadata["work_admission"]
            )
            drifted_metadata["work_admission"]["assessment_sha256"] = "b" * 64
            metadata_json, metadata_sha256 = resources._metadata(drifted_metadata)
            connection.execute(
                "UPDATE leases SET metadata_json=?, metadata_sha256=? WHERE resource_key=?",
                (metadata_json, metadata_sha256, key),
            )
            current_row = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(current_row)
        current_snapshot = resources._release_lease_snapshot(current_row)

        with patch.object(resources, "_now", return_value=140):
            with self.assertRaisesRegex(
                RuntimeError, "Journaled lease metadata does not match requested rebind"
            ):
                resources.rebind_same_owner_resources(
                    "owner-a",
                    [key],
                    purpose="stable drifted server admission rebind",
                    ttl_seconds=60,
                    metadata=metadata,
                    expected_current_leases=[current_snapshot],
                    expected_original_leases=[original_snapshot],
                )

    def test_same_owner_rebind_rejects_public_work_admission_metadata(self) -> None:
        with self.assertRaisesRegex(ValueError, "not a public authority surface"):
            resources.rebind_same_owner_resources(
                "owner-a",
                ["component:forbidden-rebind-work-admission"],
                purpose="attempt caller admission evidence during rebind",
                ttl_seconds=60,
                metadata={"work_admission": {"decision": "allow"}},
                expected_current_leases=[],
                expected_original_leases=[],
            )

    def test_task_reconciliation_preserves_live_generation_and_recreates_missing(self) -> None:
        task_id = "a" * 24
        owner = f"task:{task_id}"
        live_key = "component:task-reconcile-live"
        missing_key = "component:task-reconcile-missing"
        keys = [live_key, missing_key]
        initial_metadata = {
            "task_id": task_id,
            "host": "heim-pc",
            "attempt": 1,
            "implicit_workspace_resource_key": None,
        }
        with patch.object(resources, "_now", return_value=100):
            initial = resources.acquire_resources(
                owner,
                keys,
                purpose=f"persistent task {task_id}",
                ttl_seconds=120,
                metadata=initial_metadata,
            )
        before = {item["resource_key"]: item for item in initial["leases"]}
        resources.release_resources(owner, [missing_key])

        recovery_metadata = {
            **initial_metadata,
            "attempt": 2,
            "recovered_after_expiry": True,
        }
        with patch.object(resources, "_now", return_value=110):
            reconciled = resources.acquire_resources(
                owner,
                keys,
                purpose=f"persistent task {task_id}",
                ttl_seconds=120,
                metadata=recovery_metadata,
                _preserve_live_same_owner=True,
            )

        self.assertEqual(reconciled["preserved"], [live_key])
        after = {item["resource_key"]: item for item in reconciled["leases"]}
        self.assertEqual(
            after[live_key]["acquired_at_unix"], before[live_key]["acquired_at_unix"]
        )
        self.assertEqual(
            after[live_key]["metadata_sha256"], before[live_key]["metadata_sha256"]
        )
        self.assertEqual(after[missing_key]["acquired_at_unix"], 110)
        self.assertNotEqual(
            after[missing_key]["metadata_sha256"], before[missing_key]["metadata_sha256"]
        )
        with resources._database() as connection:
            rows = {
                row["resource_key"]: row
                for row in connection.execute(
                    "SELECT * FROM leases WHERE resource_key IN (?, ?)",
                    (live_key, missing_key),
                ).fetchall()
            }
        live_metadata = json.loads(rows[live_key]["metadata_json"])
        missing_metadata = json.loads(rows[missing_key]["metadata_json"])
        self.assertEqual(live_metadata["attempt"], 1)
        self.assertNotIn("recovered_after_expiry", live_metadata)
        self.assertEqual(missing_metadata["attempt"], 2)
        self.assertIs(missing_metadata["recovered_after_expiry"], True)

    def test_live_preservation_is_restricted_to_task_owners(self) -> None:
        with self.assertRaisesRegex(PermissionError, "requires a task owner"):
            resources.acquire_resources(
                "owner-a",
                ["component:forbidden-preservation"],
                purpose="forbidden internal mode",
                ttl_seconds=60,
                _preserve_live_same_owner=True,
            )

    def test_snapshot_guarded_renew_is_atomic_and_never_shortens(self) -> None:
        keys = ["component:renew-a", "component:renew-b"]
        with patch.object(resources, "_now", return_value=100):
            acquired = resources.acquire_resources(
                "owner-a", keys, purpose="guarded renew", ttl_seconds=120
            )
        snapshots = [
            {field: lease[field] for field in resources.LEASE_SNAPSHOT_KEYS}
            for lease in acquired["leases"]
        ]
        with patch.object(resources, "_now", return_value=110):
            renewed = resources.renew_resources(
                "owner-a",
                keys,
                ttl_seconds=30,
                expected_leases=snapshots,
            )
        self.assertTrue(renewed["snapshot_guarded"])
        self.assertEqual(
            [lease["expires_at_unix"] for lease in renewed["leases"]], [220, 220]
        )

        with patch.object(resources, "_now", return_value=120):
            with self.assertRaisesRegex(RuntimeError, "changed before renew"):
                resources.renew_resources(
                    "owner-a",
                    keys,
                    ttl_seconds=200,
                    expected_leases=snapshots,
                )
        with patch.object(resources, "_now", return_value=120):
            self.assertEqual(
                resources.list_resources(owner_id="owner-a"), renewed["leases"]
            )

    def test_live_same_owner_reentry_preserves_reclaim_provenance(self) -> None:
        key = "component:reclaim-provenance"
        with patch.object(resources, "_now", return_value=100):
            resources.acquire_resources(
                "owner-a", [key], purpose="first", ttl_seconds=30
            )
        with patch.object(resources, "_now", return_value=200):
            reclaimed = resources.acquire_resources(
                "owner-b",
                [key],
                purpose="stable",
                ttl_seconds=120,
                metadata={"scope": "stable"},
            )
        self.assertEqual(
            reclaimed["leases"][0]["reclaimed_from_owner"], "owner-a"
        )
        with patch.object(resources, "_now", return_value=210):
            renewed = resources.acquire_resources(
                "owner-b",
                [key],
                purpose="stable",
                ttl_seconds=30,
                metadata={"scope": "stable"},
            )
        self.assertEqual(renewed["leases"][0]["reclaimed_from_owner"], "owner-a")

    def test_snapshot_guarded_force_release_binds_foreign_snapshot(self) -> None:
        key = "component:force-snapshot"
        acquired = resources.acquire_resources(
            "owner-a", [key], purpose="foreign owner", ttl_seconds=60
        )
        snapshot = [
            {field: acquired["leases"][0][field] for field in resources.LEASE_SNAPSHOT_KEYS}
        ]
        released = resources.release_resources(
            "operator", [key], force=True, expected_leases=snapshot
        )
        self.assertTrue(released["snapshot_guarded"])
        self.assertEqual(released["released"][0]["owner_id"], "owner-a")
        self.assertIsNone(resources.inspect_resource(key))

    def test_snapshot_guarded_release_accepts_public_lease_record_superset(self) -> None:
        key = "component:release-public-snapshot"
        acquired = resources.acquire_resources(
            "owner-a", [key], purpose="public snapshot", ttl_seconds=60
        )
        public_lease = acquired["leases"][0]
        self.assertTrue(resources.LEASE_SNAPSHOT_KEYS.issubset(public_lease))
        self.assertIn("purpose", public_lease)
        self.assertIn("reclaimed_from_owner", public_lease)

        released = resources.release_resources(
            "owner-a", [key], expected_leases=[public_lease]
        )

        self.assertTrue(released["snapshot_guarded"])
        self.assertEqual(key, released["released"][0]["resource_key"])
        self.assertIsNone(resources.inspect_resource(key))

    def test_snapshot_guarded_release_rejects_same_owner_aba(self) -> None:
        key = "component:release-aba"
        with patch.object(resources, "_now", return_value=100):
            first = resources.acquire_resources(
                "owner-a", [key], purpose="first identity", ttl_seconds=30
            )
        stale_snapshot = [
            {field: first["leases"][0][field] for field in resources.LEASE_SNAPSHOT_KEYS}
        ]
        with patch.object(resources, "_now", return_value=200):
            second = resources.acquire_resources(
                "owner-a", [key], purpose="second identity", ttl_seconds=60
            )
        self.assertEqual(second["leases"][0]["acquired_at_unix"], 200)
        self.assertEqual(second["reclaimed"][0]["previous_owner_id"], "owner-a")

        with self.assertRaisesRegex(RuntimeError, "changed before release"):
            resources.release_resources(
                "owner-a", [key], expected_leases=stale_snapshot
            )
        with patch.object(resources, "_now", return_value=210):
            self.assertEqual(resources.inspect_resource(key), second["leases"][0])
        current_snapshot = [
            {field: second["leases"][0][field] for field in resources.LEASE_SNAPSHOT_KEYS}
        ]
        released = resources.release_resources(
            "owner-a", [key], expected_leases=current_snapshot
        )
        self.assertTrue(released["snapshot_guarded"])
        self.assertIsNone(resources.inspect_resource(key))

    def _resource_migration_backups(self) -> list[Path]:
        return sorted(
            self.database.parent.glob(
                f"{self.database.name}.schema-*.backup"
            )
        )

    def _create_resource_schema_v1(
        self,
    ) -> tuple[str, dict[str, object]]:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        metadata_json, metadata_sha256 = resources._metadata(
            {"task_id": "f" * 24, "purpose": "schema-migration"}
        )
        resource_key = "component:migration-semantic-preservation"
        with sqlite3.connect(self.database) as connection:
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO metadata(key, value) VALUES('schema_version', '1');
                CREATE TABLE leases (
                    resource_key TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    acquired_at_unix INTEGER NOT NULL,
                    updated_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    metadata_sha256 TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    reclaimed_from_owner TEXT
                );
                """
            )
            connection.execute(
                "INSERT INTO leases VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    resource_key,
                    "task:" + "f" * 24,
                    "semantic preservation fixture",
                    101,
                    102,
                    103,
                    metadata_sha256,
                    metadata_json,
                    "previous-owner",
                ),
            )
            connection.row_factory = sqlite3.Row
            original = dict(
                connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?",
                    (resource_key,),
                ).fetchone()
            )
            connection.commit()
        return resource_key, original

    def test_schema_v1_database_migrates_to_v3_without_losing_leases(self) -> None:
        self.database.parent.mkdir(parents=True)
        metadata_json, metadata_sha256 = resources._metadata({"task_id": "a" * 24})
        now = int(time.time())
        with sqlite3.connect(self.database) as connection:
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO metadata(key, value) VALUES('schema_version', '1');
                CREATE TABLE leases (
                    resource_key TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    acquired_at_unix INTEGER NOT NULL,
                    updated_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    metadata_sha256 TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    reclaimed_from_owner TEXT
                );
                """
            )
            connection.execute(
                "INSERT INTO leases VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                (
                    "component:migration-preserved",
                    "task:" + "a" * 24,
                    "migration fixture",
                    now,
                    now,
                    now + 120,
                    metadata_sha256,
                    metadata_json,
                ),
            )
            connection.commit()

        listed = resources.list_resources(owner_id="task:" + "a" * 24)

        self.assertEqual(
            ["component:migration-preserved"],
            [item["resource_key"] for item in listed],
        )
        with sqlite3.connect(self.database) as migrated:
            version = migrated.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()[0]
            tables = {
                row[0]
                for row in migrated.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        self.assertEqual("3", version)
        self.assertTrue(
            {"leases", "task_terminalizations", "task_authority_adoptions"}.issubset(
                tables
            )
        )
        backups = self._resource_migration_backups()
        self.assertEqual(1, len(backups))
        self.assertEqual(0o400, backups[0].stat().st_mode & 0o777)
        with sqlite3.connect(backups[0]) as backup:
            self.assertEqual(
                "1",
                backup.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                "ok", backup.execute("PRAGMA integrity_check").fetchone()[0]
            )
            self.assertEqual(
                "component:migration-preserved",
                backup.execute("SELECT resource_key FROM leases").fetchone()[0],
            )
        with resources._database() as reopened:
            self.assertEqual(0, reopened.total_changes)
        self.assertEqual(backups, self._resource_migration_backups())

    def test_resource_integrity_check_reports_busy_separately_from_corruption(self) -> None:
        class BusyConnection:
            def execute(self, statement: str) -> object:
                raise sqlite3.OperationalError("database is busy")

        with self.assertRaisesRegex(RuntimeError, "busy; retry"):
            resources._resource_sqlite_integrity(
                BusyConnection(),
                "Resource database",
            )

    def test_current_resource_store_opens_without_backup_or_writes(self) -> None:
        connection = resources._database()
        connection.close()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_names = sorted(item.name for item in self.database.parent.iterdir())
        self.assertEqual([], self._resource_migration_backups())
        reopened = resources._database()
        self.assertEqual(0, reopened.total_changes)
        reopened.close()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            before_names,
            sorted(item.name for item in self.database.parent.iterdir()),
        )
        self.assertEqual([], self._resource_migration_backups())

    def test_shared_resource_readers_do_not_initialize_missing_store(self) -> None:
        with patch.object(
            resources.operator, "_require_operator_mutation",
            side_effect=AssertionError("unexpected mutation gate"),
        ) as gate:
            with self.assertRaisesRegex(RuntimeError, "explicit initialization"):
                resources.count_resources(read_only=True)
            with self.assertRaisesRegex(RuntimeError, "explicit initialization"):
                resources.list_resources(read_only=True)
            with self.assertRaisesRegex(RuntimeError, "explicit initialization"):
                resources.grabowski_resource_list()
        gate.assert_not_called()
        self.assertFalse(self.database.exists())
        self.assertFalse(self.database.parent.exists())

    def test_shared_resource_readers_preserve_legacy_store_bytes(self) -> None:
        self._create_resource_schema_v1()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_files = sorted(p.name for p in self.database.parent.iterdir())
        with patch.object(
            resources.operator, "_require_operator_mutation",
            side_effect=AssertionError("unexpected mutation gate"),
        ) as gate:
            with self.assertRaisesRegex(RuntimeError, "explicit schema migration"):
                resources.count_resources(read_only=True)
            with self.assertRaisesRegex(RuntimeError, "explicit schema migration"):
                resources.list_resources(read_only=True)
            with self.assertRaisesRegex(RuntimeError, "explicit schema migration"):
                resources.grabowski_resource_list()
        gate.assert_not_called()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(before_files, sorted(p.name for p in self.database.parent.iterdir()))

    def test_public_resource_list_quiescent_snapshot_never_migrates_or_writes(self) -> None:
        owner = "operator:resource-list-quiescent"
        key = "component:resource-list-quiescent"
        acquired = resources.acquire_resources(owner, [key], purpose="list fixture")
        before = self.database.read_bytes()
        before_names = sorted(item.name for item in self.database.parent.iterdir())
        with (
            patch.object(
                resources.operator, "_require_operator_mutation",
                side_effect=AssertionError("quiescent read reached mutation gate"),
            ) as gate,
            patch.object(
                resources, "_database",
                side_effect=AssertionError("observation opened mutable database"),
            ) as mutable_open,
        ):
            for _ in range(2):
                result = resources.grabowski_resource_list(owner_id=owner)
                self.assertEqual(1, result["count"])
                self.assertEqual(acquired["leases"], result["leases"])
        gate.assert_not_called()
        mutable_open.assert_not_called()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_names, sorted(item.name for item in self.database.parent.iterdir()))

    def test_public_resource_list_retains_native_wal_admission(self) -> None:
        resources._database().close()
        keeper = sqlite3.connect(self.database)
        try:
            self.assertEqual("wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0])
            keeper.execute("PRAGMA wal_autocheckpoint=0")
            owner = "operator:resource-list-wal"
            key = "component:resource-list-wal"
            acquired = resources.acquire_resources(owner, [key], purpose="WAL fixture")
            wal = Path(str(self.database) + "-wal")
            shm = Path(str(self.database) + "-shm")
            self.assertTrue(wal.is_file())
            self.assertTrue(shm.is_file())
            before = self.database.read_bytes()
            before_wal = wal.read_bytes()
            with (
                patch.object(
                    resources.operator, "_require_operator_mutation",
                    side_effect=PermissionError("test WAL admission denied"),
                ) as gate,
                patch.object(
                    resources.sqlite_store, "inventory_native_wal_readonly_sqlite",
                    side_effect=AssertionError("denied reader opened native WAL"),
                ) as reader,
            ):
                with self.assertRaisesRegex(PermissionError, "test WAL admission denied"):
                    resources.grabowski_resource_list(owner_id=owner)
                gate.assert_called_once_with("resource_lease")
                reader.assert_not_called()
            with patch.object(
                resources, "_database",
                side_effect=AssertionError("observation opened mutable database"),
            ) as mutable_open:
                for _ in range(2):
                    result = resources.grabowski_resource_list(owner_id=owner)
                    self.assertEqual(acquired["leases"], result["leases"])
                mutable_open.assert_not_called()
            self.assertEqual(before, self.database.read_bytes())
            self.assertEqual(before_wal, wal.read_bytes())
        finally:
            keeper.close()

    def test_resource_schema_only_inventory_reports_migration_without_mutation(self) -> None:
        self._create_resource_schema_v1()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_names = sorted(item.name for item in self.database.parent.iterdir())
        inventory = resources.grabowski_resource_list(schema_only=True)
        self.assertEqual("resources", inventory["store"])
        self.assertEqual("1", inventory["observed_version"])
        self.assertEqual("3", inventory["current_version"])
        self.assertEqual(["1", "2", "3"], inventory["supported_versions"])
        self.assertIsNone(inventory["lease_contract_observed_version"])
        self.assertEqual("1", inventory["lease_contract_current_version"])
        self.assertEqual(["1"], inventory["lease_contract_supported_versions"])
        self.assertEqual("missing", inventory["lease_contract_status"])
        self.assertEqual("migration_required", inventory["status"])
        self.assertTrue(inventory["migration_required"])
        self.assertFalse(inventory["write_compatible"])
        self.assertFalse(inventory["mutation_performed"])
        self.assertEqual(
            "supported_with_exclusive_migration",
            inventory["rolling_upgrade"][
                "current_runtime_supported_older_store"
            ],
        )
        self.assertEqual(
            "unsupported_require_full_runtime_drain",
            inventory["rolling_upgrade"][
                "pre_t062_runtime_overlap_with_future_schema"
            ],
        )
        self.assertEqual(
            [{
                "from": "1",
                "to": "3",
                "lock": "exclusive_store_directory",
                "transaction": "immediate",
                "verified_backup_required": True,
            }],
            inventory["migration_path"],
        )
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(before_names, sorted(item.name for item in self.database.parent.iterdir()))
        self.assertEqual([], self._resource_migration_backups())
        with self.assertRaisesRegex(ValueError, "schema_only must be boolean"):
            resources.grabowski_resource_list(schema_only=1)
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            resources.grabowski_resource_list(schema_only=True, owner_id="task:test")

    def test_current_resource_schema_inventory_is_byte_stable(self) -> None:
        connection = resources._database()
        connection.close()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_names = sorted(item.name for item in self.database.parent.iterdir())
        original_integrity = resources._resource_sqlite_integrity
        with patch.object(
            resources,
            "_resource_sqlite_integrity",
            wraps=original_integrity,
        ) as integrity:
            connection = resources._database()
            connection.close()
        self.assertEqual(1, integrity.call_count)
        inventory = resources.grabowski_resource_list(schema_only=True)
        self.assertEqual("3", inventory["observed_version"])
        self.assertEqual("1", inventory["lease_contract_observed_version"])
        self.assertEqual("current", inventory["lease_contract_status"])
        self.assertEqual("current", inventory["status"])
        self.assertTrue(inventory["write_compatible"])
        self.assertFalse(inventory["migration_required"])
        self.assertEqual("none", inventory["required_action"])
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(before_names, sorted(item.name for item in self.database.parent.iterdir()))


    def test_resource_schema_inventory_requires_missing_reconcile_revision_contract(
        self,
    ) -> None:
        connection = resources._database()
        connection.close()
        with sqlite3.connect(self.database) as connection:
            for trigger_name in resources._resource_reconcile_revision_trigger_sql():
                connection.execute(f'DROP TRIGGER "{trigger_name}"')
            connection.execute(
                "DELETE FROM metadata WHERE key IN (?, ?)",
                (
                    resources.RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
                    resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,
                ),
            )
            connection.commit()
        before = self.database.read_bytes()

        inventory = resources.grabowski_resource_list(schema_only=True)

        self.assertEqual("3", inventory["observed_version"])
        self.assertEqual("1", inventory["lease_contract_observed_version"])
        self.assertEqual("current", inventory["lease_contract_status"])
        self.assertIsNone(
            inventory["reconcile_revision_contract_observed_version"]
        )
        self.assertEqual(
            "1", inventory["reconcile_revision_contract_current_version"]
        )
        self.assertEqual(
            "missing", inventory["reconcile_revision_contract_status"]
        )
        self.assertEqual(
            "reconcile_revision_contract_required", inventory["status"]
        )
        self.assertTrue(inventory["migration_required"])
        self.assertFalse(inventory["write_compatible"])
        self.assertEqual(
            "open_with_current_runtime_to_publish_reconcile_revision_contract",
            inventory["required_action"],
        )
        self.assertEqual(before, self.database.read_bytes())

    def test_resource_schema_inventory_blocks_missing_reconcile_revision_trigger(
        self,
    ) -> None:
        connection = resources._database()
        connection.close()
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP TRIGGER resource_reconcile_leases_update_v1")
            connection.commit()

        inventory = resources.grabowski_resource_list(schema_only=True)

        self.assertEqual("blocked", inventory["status"])
        self.assertEqual(
            "blocked", inventory["reconcile_revision_contract_status"]
        )
        self.assertFalse(inventory["write_compatible"])
        self.assertFalse(inventory["migration_required"])
        self.assertIn(
            "Resource reconcile revision triggers are incomplete or drifted",
            inventory["error"],
        )

    def test_resource_schema_inventory_blocks_malformed_reconcile_revision_token(
        self,
    ) -> None:
        connection = resources._database()
        connection.close()
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE metadata SET value='broken' WHERE key=?",
                (resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
            )
            connection.commit()

        inventory = resources.grabowski_resource_list(schema_only=True)

        self.assertEqual("blocked", inventory["status"])
        self.assertEqual(
            "blocked", inventory["reconcile_revision_contract_status"]
        )
        self.assertFalse(inventory["write_compatible"])
        self.assertFalse(inventory["migration_required"])
        self.assertIn(
            "Resource reconcile revision token is malformed",
            inventory["error"],
        )

    def test_resource_schema_inventory_blocks_if_wal_appears_during_immutable_read(self) -> None:
        connection = resources._database()
        connection.close()
        wal = Path(str(self.database) + "-wal")
        self.assertFalse(wal.exists())
        original = resources._resource_schema_version

        def create_wal_during_read(connection: sqlite3.Connection) -> str | None:
            version = original(connection)
            wal.write_bytes(b"concurrent-writer-marker")
            return version

        try:
            with patch.object(
                resources,
                "_resource_schema_version",
                side_effect=create_wal_during_read,
            ):
                inventory = resources.grabowski_resource_list(schema_only=True)
            self.assertEqual("blocked", inventory["status"])
            self.assertEqual("retry_schema_inventory", inventory["required_action"])
            self.assertFalse(inventory["write_compatible"])
            self.assertFalse(inventory["mutation_performed"])
            self.assertIn("changed while schema inventory", inventory["error"])
        finally:
            wal.unlink(missing_ok=True)

    def test_resource_schema_inventory_reads_uncheckpointed_future_wal(self) -> None:
        connection = resources._database()
        connection.close()
        keeper = sqlite3.connect(self.database)
        try:
            self.assertEqual("wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0])
            self.assertEqual(
                0, keeper.execute("PRAGMA wal_autocheckpoint=0").fetchone()[0]
            )
            keeper.execute(
                "UPDATE metadata SET value='4' WHERE key='schema_version'"
            )
            keeper.commit()
            wal = Path(str(self.database) + "-wal")
            self.assertTrue(wal.exists())
            before_database = self.database.read_bytes()
            before_wal = wal.read_bytes()
            before_names = sorted(item.name for item in self.database.parent.iterdir())
            original_connect = sqlite3.connect
            source_uri = self.database.absolute().as_uri()

            def reject_source_sqlite_open(
                database: object,
                *args: object,
                **kwargs: object,
            ) -> sqlite3.Connection:
                database_text = str(database)
                if (
                    database_text == str(self.database)
                    or database_text.startswith(source_uri)
                ):
                    raise AssertionError(
                        "Resource schema inventory must not open the source database when WAL is present"
                    )
                return original_connect(database, *args, **kwargs)

            with patch.object(
                resources.sqlite3,
                "connect",
                side_effect=reject_source_sqlite_open,
            ):
                inventory = resources.grabowski_resource_list(schema_only=True)
            self.assertEqual("4", inventory["observed_version"])
            self.assertEqual("unsupported_future", inventory["status"])
            self.assertFalse(inventory["write_compatible"])
            self.assertFalse(inventory["mutation_performed"])
            self.assertEqual(
                "fail_closed_without_mutation",
                inventory["rolling_upgrade"][
                    "current_runtime_newer_store"
                ],
            )
            self.assertEqual(
                "unsupported_require_full_runtime_drain",
                inventory["rolling_upgrade"][
                    "pre_t062_runtime_overlap_with_future_schema"
                ],
            )
            self.assertIsNotNone(inventory["recovery_instruction"])
            self.assertEqual(before_database, self.database.read_bytes())
            self.assertEqual(before_wal, wal.read_bytes())
            self.assertEqual(
                before_names,
                sorted(item.name for item in self.database.parent.iterdir()),
            )
            self.assertEqual([], self._resource_migration_backups())
        finally:
            keeper.close()

    def test_resource_backup_includes_committed_uncheckpointed_wal_data(self) -> None:
        resource_key, _ = self._create_resource_schema_v1()
        keeper = sqlite3.connect(self.database)
        try:
            self.assertEqual(
                "wal",
                keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0],
            )
            keeper.execute(
                "UPDATE leases SET updated_at_unix=999 WHERE resource_key=?",
                (resource_key,),
            )
            keeper.commit()
            self.assertTrue(Path(str(self.database) + "-wal").exists())
            resources.list_resources()
            backup = self._resource_migration_backups()[0]
            with sqlite3.connect(backup) as connection:
                self.assertEqual(
                    999,
                    connection.execute(
                        "SELECT updated_at_unix FROM leases WHERE resource_key=?",
                        (resource_key,),
                    ).fetchone()[0],
                )
        finally:
            keeper.close()

    def test_resource_backup_failure_rolls_back_without_partial_schema(self) -> None:
        resource_key, original = self._create_resource_schema_v1()
        with patch.object(
            resources.os,
            "link",
            side_effect=OSError("simulated resource backup publish failure"),
        ):
            with self.assertRaisesRegex(OSError, "backup publish failure"):
                resources.list_resources()
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            self.assertEqual(
                "1",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                original,
                dict(connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?",
                    (resource_key,),
                ).fetchone()),
            )
            self.assertEqual(
                {"metadata", "leases"},
                {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                    )
                },
            )
        self.assertEqual([], self._resource_migration_backups())
        self.assertEqual(
            [], list(self.database.parent.glob(".*.backup.tmp"))
        )
        resources.list_resources()
        self.assertEqual(1, len(self._resource_migration_backups()))

    def test_interrupted_resource_migration_rolls_back_and_reuses_backup(self) -> None:
        resource_key, original = self._create_resource_schema_v1()
        with patch.object(
            resources,
            "_validate_resource_schema_current",
            side_effect=RuntimeError("simulated resource validation failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "validation failure"):
                resources.list_resources()
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            self.assertEqual(
                "1",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                original,
                dict(connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?",
                    (resource_key,),
                ).fetchone()),
            )
        backups = self._resource_migration_backups()
        self.assertEqual(1, len(backups))
        resources.list_resources()
        self.assertEqual(backups, self._resource_migration_backups())
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(
                "3",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )

    def test_tampered_resource_backup_blocks_retry(self) -> None:
        self._create_resource_schema_v1()
        with patch.object(
            resources,
            "_validate_resource_schema_current",
            side_effect=RuntimeError("stop after resource backup"),
        ):
            with self.assertRaisesRegex(RuntimeError, "stop after resource backup"):
                resources.list_resources()
        backup = self._resource_migration_backups()[0]
        backup.chmod(0o600)
        backup.write_bytes(b"not a sqlite database")
        with self.assertRaisesRegex(RuntimeError, "corrupt"):
            resources.list_resources()
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(
                "1",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )

    def test_concurrent_resource_openers_create_one_verified_backup(self) -> None:
        self._create_resource_schema_v1()
        barrier = threading.Barrier(3)
        errors: list[BaseException] = []

        def open_store() -> None:
            try:
                barrier.wait(timeout=2)
                with resources._database():
                    pass
            except BaseException as exc:
                errors.append(exc)

        workers = [threading.Thread(target=open_store) for _ in range(2)]
        for worker in workers:
            worker.start()
        barrier.wait(timeout=2)
        for worker in workers:
            worker.join(timeout=5)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual([], errors)
        self.assertEqual(1, len(self._resource_migration_backups()))
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(
                "3",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )

    def test_schema_v2_missing_terminalization_table_fails_closed(self) -> None:
        self.database.parent.mkdir(parents=True)
        with sqlite3.connect(self.database) as connection:
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO metadata(key, value) VALUES('schema_version', '2');
                CREATE TABLE leases (
                    resource_key TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    acquired_at_unix INTEGER NOT NULL,
                    updated_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    metadata_sha256 TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    reclaimed_from_owner TEXT
                );
                """
            )
        with self.assertRaisesRegex(RuntimeError, "Unsupported resource database schema"):
            resources.list_resources()

    def test_schema_v3_missing_pending_index_fails_closed_without_repair(self) -> None:
        with resources._database():
            pass
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP INDEX task_terminalizations_pending_idx")
            connection.commit()
        before = self.database.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "indexes are incomplete"):
            resources.list_resources()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual([], self._resource_migration_backups())

    def test_resource_store_file_ready_rejects_symlink(self) -> None:
        target = self.root / "resource-store-target.sqlite3"
        target.write_bytes(b"sqlite")
        self.database.parent.mkdir(parents=True)
        self.database.symlink_to(target)

        with self.assertRaisesRegex(PermissionError, "regular file"):
            resources._resource_store_file_ready()

    def test_database_rejects_symlink(self) -> None:
        target = self.root / "real.sqlite3"
        target.write_bytes(b"")
        self.database.parent.mkdir(parents=True)
        self.database.symlink_to(target)
        with self.assertRaisesRegex(PermissionError, "may not be a symlink"):
            resources.list_resources()

    def test_repository_scope_manifest_for_owner_reads_expired_owned_lease(self) -> None:
        key = f"repo:{self.root}"
        scope = self.scope_manifest(self.root, name="expired", path=self.root)
        resources.acquire_resources(
            "owner-a",
            [key],
            purpose="expired broad repository lease",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
        )
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=0 WHERE resource_key=?", (key,)
            )
            connection.commit()
        recovered = resources.repository_scope_manifest_for_owner("owner-a", key)
        self.assertEqual(recovered, resources.nonconflict.normalize_scope_manifest(scope))

    def test_repository_scope_manifest_for_owner_rejects_owner_and_hash_drift(self) -> None:
        key = f"repo:{self.root}"
        scope = self.scope_manifest(self.root, name="integrity", path=self.root)
        resources.acquire_resources(
            "owner-a",
            [key],
            purpose="integrity-bound broad repository lease",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
        )
        with self.assertRaisesRegex(PermissionError, "another owner"):
            resources.repository_scope_manifest_for_owner("owner-b", key)
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE leases SET metadata_json='{}' WHERE resource_key=?", (key,)
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "metadata hash"):
            resources.repository_scope_manifest_for_owner("owner-a", key)

    def test_public_tool_rejects_unscoped_repository_lease(self) -> None:
        with patch.object(resources.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(
                ValueError, "scope_manifest_complete=true"
            ):
                resources.grabowski_resource_acquire(
                    "owner-a",
                    [f"repo:{self.root}"],
                    "repository work",
                    60,
                )
        self.assertIsNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_public_tool_preserves_self_scoped_repository_lease(self) -> None:
        (self.root / ".git").write_text("gitdir: /tmp/public-scoped-repo\n")
        for index, suffix in enumerate(("branch:feat/scoped", "operation:deploy", "tag:release-v1")):
            with self.subTest(suffix=suffix):
                key = f"repo:{self.root}:{suffix}"
                with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
                    resources.base, "_append_audit"
                ):
                    result = resources.grabowski_resource_acquire(
                        f"owner-{index}",
                        [key],
                        "self-scoped repository work",
                        60,
                    )
                self.assertEqual(result["leases"][0]["resource_key"], key)

    def test_scoped_repository_resource_root_scans_multiple_markers(self) -> None:
        (self.root / ".git").write_text("gitdir: /tmp/multi-marker-repo\n")
        key = f"repo:{self.root}:branch:feat/work:operation:deploy:tag:release-v1"
        self.assertEqual(resources.scoped_repository_resource_root(key), str(self.root))

    def test_public_tool_rejects_manifest_on_self_scoped_repository_lease(self) -> None:
        (self.root / ".git").write_text("gitdir: /tmp/public-scoped-repo\n")
        key = f"repo:{self.root}:branch:feat/scoped"
        scope = self.scope_manifest(self.root, name="scoped", path=self.root)
        with patch.object(resources.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(
                ValueError, "scoped repository leases must not include"
            ):
                resources.grabowski_resource_acquire(
                    "owner-a",
                    [key],
                    "scoped branch work",
                    60,
                    {
                        "scope_manifest": scope,
                        "scope_manifest_complete": True,
                    },
                )

    def test_scoped_repository_resource_root_rejects_ambiguous_marker_roots(self) -> None:
        (self.root / ".git").write_text("gitdir: /tmp/outer-marker-repo\n")
        nested = Path(f"{self.root}:branch:child")
        nested.mkdir()
        (nested / ".git").write_text("gitdir: /tmp/nested-marker-repo\n")
        key = f"repo:{nested}:tag:release-v1"
        self.assertIsNone(resources.scoped_repository_resource_root(key))

    def test_public_tool_treats_existing_marker_paths_as_broad(self) -> None:
        for marker in ("branch", "operation", "tag"):
            with self.subTest(marker=marker):
                repository = self.root / f"repo:{marker}:literal"
                repository.mkdir()
                (repository / ".git").write_text("gitdir: /tmp/marker-repo\n")
                with patch.object(resources.operator, "_require_operator_mutation"):
                    with self.assertRaisesRegex(
                        ValueError, "scope_manifest_complete=true"
                    ):
                        resources.grabowski_resource_acquire(
                            "owner-a",
                            [f"repo:{repository}"],
                            "broad marker repository work",
                            60,
                        )
                self.database.unlink(missing_ok=True)

    def test_public_tool_rejects_manifest_for_other_scoped_repository(self) -> None:
        (self.root / ".git").write_text("gitdir: /tmp/manifest-repo\n")
        other = self.root / "other-scoped-repository"
        other.mkdir()
        (other / ".git").write_text("gitdir: /tmp/other-scoped-repo\n")
        key = f"repo:{other}:branch:feat/scoped"
        scope = self.scope_manifest(self.root, name="mismatch", path=self.root)
        with patch.object(resources.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(ValueError, "scoped repository leases must not include"):
                resources.grabowski_resource_acquire(
                    "owner-a", [key], "mismatched scoped branch work", 60,
                    {"scope_manifest": scope, "scope_manifest_complete": True},
                )

    def test_public_tool_accepts_complete_repository_scope(self) -> None:
        scope = self.scope_manifest(
            self.root,
            name="public",
            path=self.root,
        )
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ):
            result = resources.grabowski_resource_acquire(
                "owner-a",
                [f"repo:{self.root}"],
                "repository work",
                60,
                {
                    "scope_manifest": scope,
                    "scope_manifest_complete": True,
                },
            )
        self.assertEqual(result["leases"][0]["resource_key"], f"repo:{self.root}")

    def test_public_tool_rejects_repository_scope_identity_mismatch(self) -> None:
        scope = self.scope_manifest(
            self.root,
            name="public",
            path=self.root,
        )
        other = self.root.parent / "other-repository"
        with patch.object(resources.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(
                ValueError, "must match metadata.scope_manifest repository"
            ):
                resources.grabowski_resource_acquire(
                    "owner-a",
                    [f"repo:{other}"],
                    "repository work",
                    60,
                    {
                        "scope_manifest": scope,
                        "scope_manifest_complete": True,
                    },
                )

    def test_public_tool_rejects_caller_selected_emergency_repository_mode(self) -> None:
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ):
            with self.assertRaisesRegex(
                ValueError, "metadata.lease_mode is not a public authority surface"
            ):
                resources.grabowski_resource_acquire(
                    "owner-a",
                    [f"repo:{self.root}"],
                    "emergency recovery",
                    60,
                    {"lease_mode": "emergency-recovery"},
                )

    def test_core_rejects_non_bureau_emergency_repository_mode(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "metadata.lease_mode is not an authority surface"
        ):
            resources.acquire_resources(
                "owner-a",
                [f"repo:{self.root}"],
                purpose="emergency recovery",
                ttl_seconds=60,
                metadata={"lease_mode": "emergency-recovery"},
            )
        self.assertFalse(self.database.exists())

    def test_public_tool_does_not_accept_bureau_phase_for_other_repository(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "metadata.scope_manifest_complete=true"
        ):
            resources.grabowski_resource_acquire(
                "owner-a",
                [f"repo:{self.root}"],
                "claimed recovery",
                60,
                {
                    "bureau_phase": "emergency-recovery",
                    "bureau_justification": "not the Bureau repository",
                    "bureau_expected_head": "a" * 40,
                },
            )

    def test_public_bureau_emergency_pass_through_rejects_mixed_repositories(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "metadata.scope_manifest_complete=true"
        ):
            resources._public_repository_scope_keys(
                [
                    resources.bureau_leases.BROAD_BUREAU_REPOSITORY_KEY,
                    f"repo:{self.root}",
                ],
                {"bureau_phase": "emergency-recovery"},
            )

    def test_public_broad_bureau_work_still_requires_complete_scope(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "metadata.scope_manifest_complete=true"
        ):
            resources._public_repository_scope_keys(
                [resources.bureau_leases.BROAD_BUREAU_REPOSITORY_KEY],
                {"bureau_phase": "work"},
            )

    def test_tool_audits_hash_only_metadata(self) -> None:
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ) as audit:
            result = resources.grabowski_resource_acquire(
                "owner-a", ["port:9222"], "browser", 60,
                {"private": "not returned"},
            )
        self.assertNotIn("metadata", result["leases"][0])
        self.assertIn("metadata_sha256", result["leases"][0])
        self.assertNotIn("private", str(audit.call_args.args[0]))

    def test_public_nonconflict_live_path_deny_is_structured_and_fail_closed(self) -> None:
        path = self.root / "owned.py"
        key = f"path:{path}"
        resources.acquire_resources(
            "owner-a", [key], purpose="live exact path", ttl_seconds=120
        )
        before = resources.inspect_resource(key)
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ) as append_audit:
            result = resources.grabowski_resource_nonconflict_assess(
                key, "owner-b", [key], "request path", {}, False
            )
        after = resources.inspect_resource(key)
        self.assertEqual("deny", result["decision"])
        self.assertEqual("exact-path-owner-release-required", result["code"])
        self.assertEqual("exact_path_lease", result["blocker_type"])
        self.assertNotIn("proof", result)
        self.assertEqual("owner-a", result["blocked_lease"]["owner_id"])
        self.assertEqual(before, after)
        self.assertIn("permission_to_release_other_owner", result["does_not_establish"])
        self.assertIn("retry_authority", result["does_not_establish"])
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_resources(
                "owner-b", [key], purpose="must remain blocked", ttl_seconds=60
            )
        audit = append_audit.call_args.args[0]
        self.assertEqual("deny", audit["decision"])
        self.assertEqual("exact-path-owner-release-required", audit["code"])
        self.assertNotIn("proof_sha256", audit)

    def test_public_nonconflict_absent_path_keeps_stable_code(self) -> None:
        key = f"path:{self.root / 'absent.py'}"
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ) as append_audit:
            result = resources.grabowski_resource_nonconflict_assess(
                key, "owner-b", [key], "request absent path", {}, False
            )
        self.assertEqual("deny", result["decision"])
        self.assertEqual("blocked-path-lease-absent-or-expired", result["code"])
        self.assertEqual("exact_path_lease", result["blocker_type"])
        self.assertNotIn("proof", result)
        self.assertEqual(result["code"], append_audit.call_args.args[0]["code"])

    def test_public_nonconflict_unsupported_blocker_keeps_stable_code(self) -> None:
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ) as append_audit:
            result = resources.grabowski_resource_nonconflict_assess(
                "port:9222", "owner-b", ["port:9223"], "unsupported blocker", {}, False
            )
        self.assertEqual("deny", result["decision"])
        self.assertEqual("unsupported-blocker-type", result["code"])
        self.assertEqual("port", result["blocker_type"])
        self.assertNotIn("proof", result)
        self.assertEqual("unsupported-blocker-type", append_audit.call_args.args[0]["code"])

    def test_public_nonconflict_repository_allow_preserves_proof_path(self) -> None:
        blocked_key = f"repo:{self.root}"
        existing_path = self.root / "existing.py"
        requested_path = self.root / "requested.py"
        existing_scope = self.scope_manifest(
            self.root, name="existing", path=existing_path
        )
        requested_scope = self.scope_manifest(
            self.root, name="requested", path=requested_path
        )
        resources.acquire_resources(
            "owner-a",
            [blocked_key],
            purpose="broad repository blocker",
            ttl_seconds=120,
            metadata={
                "scope_manifest": existing_scope,
                "scope_manifest_complete": True,
            },
        )
        requested_key = f"path:{requested_path.resolve()}"
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ) as append_audit:
            result = resources.grabowski_resource_nonconflict_assess(
                blocked_key,
                "owner-b",
                [requested_key],
                "disjoint repository work",
                requested_scope,
                True,
            )
        self.assertEqual("allow", result["decision"])
        self.assertIn("proof", result)
        self.assertEqual("allow", result["proof"]["decision"])
        audit = append_audit.call_args.args[0]
        self.assertEqual(result["proof"]["proof_sha256"], audit["proof_sha256"])
        self.assertNotIn("code", audit)

    def test_public_nonconflict_repository_deny_remains_typed(self) -> None:
        blocked_key = f"repo:{self.root}"
        shared_path = self.root / "shared.py"
        existing_scope = self.scope_manifest(
            self.root, name="existing", path=shared_path
        )
        requested_scope = self.scope_manifest(
            self.root, name="requested", path=shared_path
        )
        resources.acquire_resources(
            "owner-a",
            [blocked_key],
            purpose="broad repository blocker",
            ttl_seconds=120,
            metadata={
                "scope_manifest": existing_scope,
                "scope_manifest_complete": True,
            },
        )
        requested_key = f"path:{shared_path.resolve()}"
        with patch.object(resources.operator, "_require_operator_mutation"), patch.object(
            resources.base, "_append_audit"
        ) as append_audit:
            with self.assertRaises(resources.nonconflict.NonConflictDenied) as raised:
                resources.grabowski_resource_nonconflict_assess(
                    blocked_key,
                    "owner-b",
                    [requested_key],
                    "overlapping repository work",
                    requested_scope,
                    True,
                )
        self.assertEqual("scope-conflict", raised.exception.code)
        append_audit.assert_not_called()

    def test_public_nonconflict_rejects_malformed_assessor_shapes(self) -> None:
        common = {
            "blocked_resource_key": "path:/tmp/example",
            "requesting_owner": "owner-b",
        }
        variants = [
            ({**common, "decision": "allow"}, "missing its proof"),
            (
                {
                    **common,
                    "decision": "deny",
                    "code": "exact-path-owner-release-required",
                    "blocker_type": "exact_path_lease",
                    "proof": {},
                },
                "must not include a proof",
            ),
            ({**common, "decision": "deny"}, "stable classification"),
        ]
        for result, message in variants:
            with self.subTest(result=result), patch.object(
                resources.operator, "_require_operator_mutation"
            ), patch.object(
                resources, "assess_nonconflict", return_value=result
            ), patch.object(resources.base, "_append_audit") as append_audit:
                with self.assertRaisesRegex(RuntimeError, message):
                    resources.grabowski_resource_nonconflict_assess(
                        "path:/tmp/example", "owner-b", [], "shape", {}, False
                    )
                append_audit.assert_not_called()

    def _operator_terminal_evidence(
        self, *, status: str = "success"
    ) -> dict[str, object]:
        material: dict[str, object] = {
            "schema_version": 1,
            "kind": "grabowski_captain_operator_lease_terminal_evidence",
            "status": status,
            "guard_owner_id": "captain-merge:test-operator",
            "dispatch_called": status == "success",
            "execution_invoked": status == "success",
            "verification_passed": status == "success",
            "observed_at_unix_ns": time.time_ns(),
        }
        return {
            **material,
            "terminal_evidence_sha256": merge_guard._sha256_json(material),
        }

    def _operator_delegation(
        self, evidence: dict[str, object], *, digest: str = "d" * 64
    ) -> dict[str, object]:
        return {**evidence, "delegation_sha256": digest}

    def _operator_authority_resource_key(self, owner: str) -> str:
        return (
            "gate:operator-lease-authority:"
            + hashlib.sha256(owner.encode("utf-8")).hexdigest()
        )

    def _operator_authority_gate(
        self,
        owner: str,
        evidence: dict[str, object],
        *,
        guard_owner: str = "captain-merge:test-operator",
        delegation_sha256: str = "d" * 64,
    ) -> str:
        resource_keys = evidence["resource_keys"]
        authority_key = self._operator_authority_resource_key(owner)
        resources.acquire_resources(
            guard_owner,
            [authority_key],
            purpose="test direct Operator authority",
            ttl_seconds=120,
            metadata={
                "operator_lease_delegation": {
                    "lease_owner_id_sha256": hashlib.sha256(
                        owner.encode("utf-8")
                    ).hexdigest(),
                    "resource_keys_sha256": merge_guard._sha256_json(
                        resource_keys
                    ),
                    "lease_bindings_sha256": evidence[
                        "lease_bindings_sha256"
                    ],
                    "delegation_sha256": delegation_sha256,
                }
            },
        )
        return authority_key

    def test_operator_lease_delegation_evidence_binds_complete_live_set(self) -> None:
        owner = "operator:test-direct-owner"
        keys = ["component:operator-a", "component:operator-b"]
        resources.acquire_resources(
            owner, keys, purpose="direct Operator work", ttl_seconds=120
        )

        evidence = resources.operator_lease_delegation_evidence(owner)

        self.assertEqual(owner, evidence["lease_owner_id"])
        self.assertEqual(keys, evidence["resource_keys"])
        self.assertEqual(2, len(evidence["lease_snapshots"]))
        self.assertEqual(
            evidence["lease_bindings_sha256"],
            merge_guard._sha256_json(evidence["lease_snapshots"]),
        )
        with self.assertRaisesRegex(ValueError, "complete current owner lease set"):
            resources.operator_lease_delegation_evidence(owner, [keys[0]])
        with self.assertRaisesRegex(ValueError, "direct Operator lease owner"):
            resources.operator_lease_delegation_evidence("captain-test-owner")

    def test_operator_lease_terminal_convergence_releases_exact_and_replays(self) -> None:
        owner = "operator:test-terminal-owner"
        keys = ["component:operator-terminal-a", "component:operator-terminal-b"]
        resources.acquire_resources(
            owner, keys, purpose="direct Operator work", ttl_seconds=120
        )
        evidence = resources.operator_lease_delegation_evidence(owner)
        terminal = self._operator_terminal_evidence()
        delegation_sha256 = "d" * 64
        authority_key = self._operator_authority_gate(
            owner, evidence, delegation_sha256=delegation_sha256
        )

        result = resources.reconcile_delegated_operator_leases(
            owner,
            evidence["lease_snapshots"],
            expected_lease_bindings_sha256=evidence["lease_bindings_sha256"],
            delegation_sha256=delegation_sha256,
            authority_resource_key=authority_key,
            terminal_source=terminal,
        )

        self.assertTrue(result["converged"])
        self.assertEqual(keys, [item["resource_key"] for item in result["released"]])
        self.assertEqual([], resources.list_resources(owner_id=owner))

        resources.release_resources(
            "captain-merge:test-operator", [authority_key]
        )
        replay = resources.reconcile_delegated_operator_leases(
            owner,
            evidence["lease_snapshots"],
            expected_lease_bindings_sha256=evidence["lease_bindings_sha256"],
            delegation_sha256=delegation_sha256,
            authority_resource_key=authority_key,
            terminal_source=terminal,
        )
        self.assertTrue(replay["converged"])
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(keys, replay["already_absent"])

    def test_operator_lease_terminal_convergence_requires_bound_authority_gate(self) -> None:
        owner = "operator:test-missing-authority"
        key = "component:operator-missing-authority"
        resources.acquire_resources(
            owner, [key], purpose="direct Operator work", ttl_seconds=120
        )
        evidence = resources.operator_lease_delegation_evidence(owner)
        authority_key = self._operator_authority_resource_key(owner)

        with self.assertRaisesRegex(ValueError, "authority gate is not live"):
            resources.reconcile_delegated_operator_leases(
                owner,
                evidence["lease_snapshots"],
                expected_lease_bindings_sha256=evidence[
                    "lease_bindings_sha256"
                ],
                delegation_sha256="d" * 64,
                authority_resource_key=authority_key,
                terminal_source=self._operator_terminal_evidence(),
            )
        self.assertIsNotNone(resources.inspect_resource(key))

        self._operator_authority_gate(
            owner, evidence, delegation_sha256="e" * 64
        )
        with self.assertRaisesRegex(ValueError, "authority gate binding mismatch"):
            resources.reconcile_delegated_operator_leases(
                owner,
                evidence["lease_snapshots"],
                expected_lease_bindings_sha256=evidence[
                    "lease_bindings_sha256"
                ],
                delegation_sha256="d" * 64,
                authority_resource_key=authority_key,
                terminal_source=self._operator_terminal_evidence(),
            )
        self.assertIsNotNone(resources.inspect_resource(key))

    def test_operator_lease_terminal_convergence_retains_drift_and_growth(self) -> None:
        owner = "operator:test-drift-owner"
        key = "component:operator-drift"
        resources.acquire_resources(
            owner, [key], purpose="direct Operator work", ttl_seconds=120
        )
        evidence = resources.operator_lease_delegation_evidence(owner)
        resources.renew_resources(owner, [key], ttl_seconds=180)

        drift = resources.reconcile_delegated_operator_leases(
            owner,
            evidence["lease_snapshots"],
            expected_lease_bindings_sha256=evidence["lease_bindings_sha256"],
            delegation_sha256="d" * 64,
            authority_resource_key=self._operator_authority_resource_key(owner),
            terminal_source=self._operator_terminal_evidence(),
        )
        self.assertFalse(drift["converged"])
        self.assertEqual("lease_changed", drift["retained"][0]["reason"])
        self.assertIsNotNone(resources.inspect_resource(key))

        fresh = resources.operator_lease_delegation_evidence(owner)
        extra = "component:operator-growth"
        resources.acquire_resources(
            owner, [extra], purpose="late direct Operator work", ttl_seconds=120
        )
        growth = resources.reconcile_delegated_operator_leases(
            owner,
            fresh["lease_snapshots"],
            expected_lease_bindings_sha256=fresh["lease_bindings_sha256"],
            delegation_sha256="d" * 64,
            authority_resource_key=self._operator_authority_resource_key(owner),
            terminal_source=self._operator_terminal_evidence(),
        )
        self.assertFalse(growth["converged"])
        self.assertEqual("owner_lease_set_changed", growth["retained"][0]["reason"])
        self.assertIsNotNone(growth["unexpected_owner_resource_keys_sha256"])
        self.assertIsNotNone(resources.inspect_resource(key))
        self.assertIsNotNone(resources.inspect_resource(extra))

    def test_operator_lease_delegation_rejects_owner_held_authority_gate(self) -> None:
        owner = "operator:test-reserved-authority"
        authority_key = (
            "gate:operator-lease-authority:"
            + hashlib.sha256(owner.encode("utf-8")).hexdigest()
        )
        resources.acquire_resources(
            owner,
            [authority_key],
            purpose="invalid preheld authority",
            ttl_seconds=120,
        )

        with self.assertRaisesRegex(ValueError, "reserved delegation authority gate"):
            resources.operator_lease_delegation_evidence(owner)
        self.assertIsNotNone(resources.inspect_resource(authority_key))

    def test_operator_merge_delegation_requires_target_bound_lease(self) -> None:
        repository = self.root / "operator-target-repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        changed_path.parent.mkdir()
        changed_path.write_text("x", encoding="utf-8")
        owner = "operator:test-unrelated-owner"
        resources.acquire_resources(
            owner,
            ["component:unrelated-direct-operator-work"],
            purpose="unrelated direct Operator work",
            ttl_seconds=120,
        )
        evidence = resources.operator_lease_delegation_evidence(owner)
        guard_keys = merge_guard.merge_guard_resource_keys(
            repository,
            repo_slug="heimgewebe/grabowski",
            pr_number=57,
            base="main",
            head="feat/work",
        )
        metadata = {
            "merge_guard": {
                "head_sha": "a" * 40,
                "diff_sha256": "b" * 64,
                "base_branch": "main",
                "head_branch": "feat/work",
            }
        }

        with self.assertRaisesRegex(ValueError, "do not bind the merge target"):
            resources.acquire_merge_guard_resources(
                "captain-merge:operator-target",
                owner,
                guard_keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="target-bound direct Operator guard",
                ttl_seconds=60,
                metadata=metadata,
                delegated_operator=self._operator_delegation(evidence),
            )
        self.assertIsNotNone(
            resources.inspect_resource("component:unrelated-direct-operator-work")
        )

    def test_operator_merge_authority_gate_serializes_parallel_adoption(self) -> None:
        repository = self.root / "operator-authority-repo"
        repository.mkdir()
        changed_path = repository / "src" / "target.py"
        changed_path.parent.mkdir()
        changed_path.write_text("x", encoding="utf-8")
        owner = "operator:test-authority-owner"
        guard_keys = merge_guard.merge_guard_resource_keys(
            repository,
            repo_slug="heimgewebe/grabowski",
            pr_number=57,
            base="main",
            head="feat/work",
        )
        head_key = next(
            key
            for key in guard_keys
            if key.startswith("component:github-branch:")
            and key.endswith(":" + WORK_BRANCH_ID)
        )
        resources.acquire_resources(
            owner, [head_key], purpose="direct Operator work", ttl_seconds=120
        )
        evidence = resources.operator_lease_delegation_evidence(owner)
        metadata = {
            "merge_guard": {
                "head_sha": "a" * 40,
                "diff_sha256": "b" * 64,
                "base_branch": "main",
                "head_branch": "feat/work",
            }
        }

        first = resources.acquire_merge_guard_resources(
            "captain-merge:operator-authority-first",
            owner,
            guard_keys,
            repository=str(repository),
            changed_paths=[str(changed_path)],
            purpose="direct Operator authority guard",
            ttl_seconds=60,
            metadata=metadata,
            delegated_operator=self._operator_delegation(evidence),
        )

        authority_key = first["delegated_operator_authority_key"]
        self.assertIsNotNone(authority_key)
        authority_lease = resources.inspect_resource(authority_key)
        self.assertIsNotNone(authority_lease)
        self.assertEqual(
            "captain-merge:operator-authority-first",
            authority_lease["owner_id"],
        )
        with self.assertRaises(resources.ResourceConflict):
            resources.acquire_merge_guard_resources(
                "captain-merge:operator-authority-second",
                owner,
                guard_keys,
                repository=str(repository),
                changed_paths=[str(changed_path)],
                purpose="parallel direct Operator authority guard",
                ttl_seconds=60,
                metadata=metadata,
                delegated_operator=self._operator_delegation(evidence),
            )
        resources.release_resources(
            "captain-merge:operator-authority-first",
            first["held_resource_keys"],
        )
        self.assertIsNone(resources.inspect_resource(authority_key))
        self.assertIsNotNone(resources.inspect_resource(head_key))

    def test_operator_lease_terminal_convergence_rejects_missing_terminal_evidence(self) -> None:
        owner = "operator:test-terminal-evidence"
        key = "component:operator-terminal-evidence"
        resources.acquire_resources(
            owner, [key], purpose="direct Operator work", ttl_seconds=120
        )
        evidence = resources.operator_lease_delegation_evidence(owner)
        terminal = self._operator_terminal_evidence()
        terminal["terminal_evidence_sha256"] = "0" * 64

        with self.assertRaisesRegex(ValueError, "terminal evidence digest"):
            resources.reconcile_delegated_operator_leases(
                owner,
                evidence["lease_snapshots"],
                expected_lease_bindings_sha256=evidence["lease_bindings_sha256"],
                delegation_sha256="d" * 64,
                authority_resource_key=self._operator_authority_resource_key(owner),
                terminal_source=terminal,
            )
        self.assertIsNotNone(resources.inspect_resource(key))

    def test_broad_repository_lease_runs_read_only_admission_before_write(self) -> None:
        (self.root / ".git").mkdir()
        scope = self.scope_manifest(self.root, name="admission", path=self.root)
        calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            calls.append(dict(kwargs))
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "read_only": True,
            }

        result = resources.acquire_resources(
            "owner-a",
            [f"repo:{self.root}"],
            purpose="admission-bound repository work",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
            admission_assessor=assessor,
        )

        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["operation"], "broad_repository_lease")
        self.assertEqual(calls[0]["repo"], str(self.root.resolve()))
        self.assertEqual(result["work_admission"][0]["decision"], "allow")
        stored = resources.inspect_resource(f"repo:{self.root}")
        self.assertIsNotNone(stored)

    def test_broad_repository_read_only_scope_skips_work_admission(self) -> None:
        (self.root / ".git").mkdir()
        scope = self.scope_manifest(
            self.root,
            name="read-only-admission",
            path=self.root,
            effects=["read"],
        )
        scope["worktree"] = str(self.root)
        scope["paths"] = []

        def assessor(**_kwargs: object) -> dict[str, object]:
            self.fail("read-only repository observation must not require work admission")

        result = resources.acquire_resources(
            "owner-a",
            [f"repo:{self.root}"],
            purpose="read-only repository observation",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
            admission_assessor=assessor,
        )

        self.assertEqual(
            result["work_admission"],
            [
                {
                    "repository": str(self.root.resolve()),
                    "decision": "allow",
                    "reason": "attested-read-only-scope",
                    "read_only": True,
                }
            ],
        )
        self.assertIsNotNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_broad_repository_full_scope_reaches_exact_checkout_admission(self) -> None:
        (self.root / ".git").mkdir()
        scoped_path = self.root / "src" / "example.py"
        scope = self.scope_manifest(
            self.root, name="full-scope-admission", path=scoped_path
        )
        calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            call = dict(kwargs)
            calls.append(call)
            call.pop("mode")
            return work_admission.assess_repository_admission(
                **call,
                inventory_loader=lambda _repo: {
                    "worktrees": [
                        {
                            "path": str(self.root),
                            "is_main": True,
                            "status": {"dirty": True},
                            "coordination": {
                                "blocking": False,
                                "resource_leases": [],
                                "tasks": [],
                                "processes": [],
                            },
                        }
                    ],
                    "inventory_sha256": "a" * 64,
                },
                reconciliation_loader=lambda _repo: {
                    "bindings": [],
                    "pagination": {"has_more": False},
                    "source_snapshot": {"repository_errors": []},
                    "snapshot_sha256": "b" * 64,
                },
            )

        result = resources.acquire_resources(
            "owner-a",
            [f"repo:{self.root}"],
            purpose="full scope admission integration",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
            admission_assessor=assessor,
        )

        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0]["requested_scope"],
            resources.nonconflict.normalize_scope_manifest(scope),
        )
        self.assertEqual(result["work_admission"][0]["decision"], "allow")
        self.assertIsNotNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_broad_repository_same_owner_reentry_preserves_admission_generation(self) -> None:
        (self.root / ".git").mkdir()
        key = f"repo:{self.root}"
        scope = self.scope_manifest(self.root, name="admission-reentry", path=self.root)
        calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            calls.append(dict(kwargs))
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "read_only": True,
            }

        first = resources.acquire_resources(
            "owner-a",
            [key],
            purpose="stable admitted repository work",
            ttl_seconds=120,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
            admission_assessor=assessor,
        )
        with resources._database() as connection:
            original = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(original)

        def unexpected_assessor(**_kwargs: object) -> dict[str, object]:
            raise AssertionError("same-owner live reentry must not rerun admission")

        second = resources.acquire_resources(
            "owner-a",
            [key],
            purpose="stable admitted repository work",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
            admission_assessor=unexpected_assessor,
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(second["preserved"], [key])
        self.assertEqual(
            second["leases"][0]["metadata_sha256"], first["leases"][0]["metadata_sha256"]
        )
        self.assertEqual(
            second["leases"][0]["acquired_at_unix"], first["leases"][0]["acquired_at_unix"]
        )
        with resources._database() as connection:
            current = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertEqual(current["metadata_json"], original["metadata_json"])
        self.assertEqual(current["metadata_sha256"], original["metadata_sha256"])

    def test_branch_attempt_same_owner_cas_blocks_live_duplicate_and_preserves_sequential_continuation(self) -> None:
        (self.root / ".git").mkdir()
        owner = "operator:same-owner"
        branch = "feat/same-owner-cas"
        preimage = "a" * 64

        first = resources.acquire_branch_mutation_attempt(
            owner,
            str(self.root),
            branch,
            operation_id="operation-a",
            attempt_id="attempt-1",
            expected_preimage_sha256=preimage,
            ttl_seconds=120,
        )
        with self.assertRaises(resources.SameOwnerBranchAttemptConflict) as duplicate:
            resources.acquire_branch_mutation_attempt(
                owner,
                str(self.root),
                branch,
                operation_id="operation-a",
                attempt_id="attempt-1",
                expected_preimage_sha256=preimage,
                ttl_seconds=120,
            )
        self.assertTrue(duplicate.exception.already_running)
        self.assertEqual(
            duplicate.exception.existing_binding_sha256,
            duplicate.exception.requested_binding_sha256,
        )

        resources.complete_branch_mutation_attempt(first)
        continued = resources.acquire_branch_mutation_attempt(
            owner,
            str(self.root),
            branch,
            operation_id="operation-a",
            attempt_id="attempt-1",
            expected_preimage_sha256=preimage,
            ttl_seconds=120,
        )
        self.assertEqual(
            first["attempt_binding_sha256"], continued["attempt_binding_sha256"]
        )

        with self.assertRaises(resources.SameOwnerBranchAttemptConflict) as blocked:
            resources.acquire_branch_mutation_attempt(
                owner,
                str(self.root),
                branch,
                operation_id="operation-b",
                attempt_id="attempt-2",
                expected_preimage_sha256=preimage,
                ttl_seconds=120,
            )
        self.assertEqual(first["resource_key"], blocked.exception.resource_key)
        self.assertFalse(blocked.exception.already_running)
        self.assertNotEqual(
            blocked.exception.existing_binding_sha256,
            blocked.exception.requested_binding_sha256,
        )

        disjoint = resources.acquire_branch_mutation_attempt(
            owner,
            str(self.root),
            "feat/disjoint",
            operation_id="operation-b",
            attempt_id="attempt-2",
            expected_preimage_sha256=preimage,
            ttl_seconds=120,
        )
        self.assertNotEqual(first["resource_key"], disjoint["resource_key"])
        self.assertEqual(owner, disjoint["lease"]["owner_id"])

    def test_branch_attempt_concurrent_exact_duplicate_admits_only_one(self) -> None:
        (self.root / ".git").mkdir()
        with resources._database():
            pass
        start_barrier = threading.Barrier(3)
        overlay_barrier = threading.Barrier(2)
        admitted: list[dict[str, object]] = []
        conflicts: list[resources.SameOwnerBranchAttemptConflict] = []
        errors: list[BaseException] = []
        original_overlay = resources._overlay_live_same_owner_branch_attempt

        def synchronize_empty_overlay(**kwargs: object) -> None:
            result = original_overlay(**kwargs)
            if result is not None:
                raise AssertionError("both callers must observe the empty overlay path")
            overlay_barrier.wait(timeout=2)

        def acquire() -> None:
            try:
                start_barrier.wait(timeout=2)
                admitted.append(
                    resources.acquire_branch_mutation_attempt(
                        "operator:concurrent-duplicate",
                        str(self.root),
                        "feat/concurrent-duplicate",
                        operation_id="operation-a",
                        attempt_id="attempt-1",
                        expected_preimage_sha256="e" * 64,
                        ttl_seconds=120,
                    )
                )
            except resources.SameOwnerBranchAttemptConflict as exc:
                conflicts.append(exc)
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=acquire) for _ in range(2)]
        with patch.object(
            resources,
            "_overlay_live_same_owner_branch_attempt",
            side_effect=synchronize_empty_overlay,
        ):
            for thread in threads:
                thread.start()
            start_barrier.wait(timeout=2)
            for thread in threads:
                thread.join(timeout=2)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual([], errors)
        self.assertEqual(1, len(admitted))
        self.assertEqual(1, len(conflicts))
        self.assertTrue(conflicts[0].already_running)
        self.assertEqual(
            admitted[0]["attempt_binding_sha256"],
            conflicts[0].existing_binding_sha256,
        )
        self.assertEqual(
            conflicts[0].existing_binding_sha256,
            conflicts[0].requested_binding_sha256,
        )
        resources.complete_branch_mutation_attempt(admitted[0])

    def test_branch_attempt_preserves_and_restores_existing_work_lane_branch_lease(self) -> None:
        (self.root / ".git").mkdir()
        lane_id = "a" * 32
        owner = f"lane:{lane_id}"
        branch = "feat/work-lane-attempt"
        key = f"repo:{self.root}:branch:{branch}"
        metadata = self.work_lane_metadata(
            self.root, target=self.root / "writer", lane_id=lane_id
        )
        resources.acquire_resources(
            owner,
            [key],
            purpose="work lane writer authority",
            ttl_seconds=120,
            metadata=metadata,
        )
        with resources._database() as connection:
            original = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(original)
        original_record = dict(original)

        attempt = resources.acquire_branch_mutation_attempt(
            owner,
            str(self.root),
            branch,
            operation_id="operation-a",
            attempt_id="attempt-1",
            expected_preimage_sha256="b" * 64,
            ttl_seconds=60,
        )
        self.assertEqual("preexisting", attempt["lease_origin"])
        self.assertTrue(attempt["preserved"])
        self.assertEqual(
            original_record["purpose"], attempt["lease"]["purpose"]
        )
        with resources._database() as connection:
            active = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(active)
        active_metadata = resources._row_metadata(active)
        self.assertEqual(original_record["purpose"], active["purpose"])
        self.assertEqual(
            original_record["acquired_at_unix"], active["acquired_at_unix"]
        )
        self.assertEqual(
            original_record["updated_at_unix"], active["updated_at_unix"]
        )
        self.assertEqual(
            original_record["expires_at_unix"], active["expires_at_unix"]
        )
        self.assertEqual(
            original_record["metadata_sha256"],
            active_metadata[resources.BRANCH_MUTATION_ATTEMPT_METADATA_KEY][
                "previous_metadata_sha256"
            ],
        )

        with self.assertRaises(resources.SameOwnerBranchAttemptConflict):
            resources.acquire_branch_mutation_attempt(
                owner,
                str(self.root),
                branch,
                operation_id="operation-b",
                attempt_id="attempt-2",
                expected_preimage_sha256="b" * 64,
                ttl_seconds=60,
            )

        cleanup = resources.complete_branch_mutation_attempt(attempt)
        self.assertEqual("restored", cleanup["action"])
        with resources._database() as connection:
            restored = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(restored)
        self.assertEqual(original_record["purpose"], restored["purpose"])
        self.assertEqual(
            original_record["acquired_at_unix"], restored["acquired_at_unix"]
        )
        self.assertEqual(
            original_record["updated_at_unix"], restored["updated_at_unix"]
        )
        self.assertEqual(
            original_record["expires_at_unix"], restored["expires_at_unix"]
        )
        self.assertEqual(
            original_record["metadata_sha256"], restored["metadata_sha256"]
        )
        self.assertEqual(original_record["metadata_json"], restored["metadata_json"])

    def test_branch_attempt_temporarily_extends_short_work_lane_lease_and_restores_expiry(self) -> None:
        (self.root / ".git").mkdir()
        lane_id = "b" * 32
        owner = f"lane:{lane_id}"
        branch = "feat/work-lane-short-expiry"
        key = f"repo:{self.root}:branch:{branch}"
        metadata = self.work_lane_metadata(
            self.root, target=self.root / "writer", lane_id=lane_id
        )
        resources.acquire_resources(
            owner,
            [key],
            purpose="work lane writer authority",
            ttl_seconds=30,
            metadata=metadata,
        )
        with resources._database() as connection:
            original = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(original)
        original_record = dict(original)

        attempt = resources.acquire_branch_mutation_attempt(
            owner,
            str(self.root),
            branch,
            operation_id="operation-a",
            attempt_id="attempt-1",
            expected_preimage_sha256="c" * 64,
            ttl_seconds=120,
        )
        with resources._database() as connection:
            active = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(active)
        active_metadata = resources._row_metadata(active)
        marker = active_metadata[resources.BRANCH_MUTATION_ATTEMPT_METADATA_KEY]
        self.assertEqual(
            original_record["expires_at_unix"], marker["previous_expires_at_unix"]
        )
        self.assertEqual(active["expires_at_unix"], marker["attempt_expires_at_unix"])
        self.assertGreater(active["expires_at_unix"], original_record["expires_at_unix"])
        self.assertEqual(
            original_record["expires_at_unix"], attempt["previous_expires_at_unix"]
        )

        cleanup = resources.complete_branch_mutation_attempt(attempt)
        self.assertEqual("restored", cleanup["action"])
        with resources._database() as connection:
            restored = connection.execute(
                "SELECT * FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIsNotNone(restored)
        self.assertEqual(
            original_record["expires_at_unix"], restored["expires_at_unix"]
        )
        self.assertEqual(original_record["metadata_json"], restored["metadata_json"])
        self.assertEqual(
            original_record["metadata_sha256"], restored["metadata_sha256"]
        )

    def test_branch_attempt_only_lease_is_snapshot_released_after_terminal_readback(self) -> None:
        (self.root / ".git").mkdir()
        branch = "feat/attempt-only-cleanup"
        attempt = resources.acquire_branch_mutation_attempt(
            "operator:attempt-only",
            str(self.root),
            branch,
            operation_id="operation-a",
            attempt_id="attempt-1",
            expected_preimage_sha256="d" * 64,
            ttl_seconds=60,
        )
        self.assertEqual("attempt_only", attempt["lease_origin"])
        cleanup = resources.complete_branch_mutation_attempt(attempt)
        self.assertEqual("released", cleanup["action"])
        self.assertTrue(cleanup["snapshot_guarded"])
        self.assertIsNone(resources.inspect_resource(attempt["resource_key"]))

    def test_branch_attempt_only_cleanup_rejects_snapshot_drift(self) -> None:
        (self.root / ".git").mkdir()
        attempt = resources.acquire_branch_mutation_attempt(
            "operator:attempt-only-drift",
            str(self.root),
            "feat/attempt-only-drift",
            operation_id="operation-a",
            attempt_id="attempt-1",
            expected_preimage_sha256="e" * 64,
            ttl_seconds=120,
        )
        key = attempt["resource_key"]
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET updated_at_unix=updated_at_unix+1 WHERE resource_key=?",
                (key,),
            )

        with self.assertRaisesRegex(RuntimeError, "changed before cleanup"):
            resources.complete_branch_mutation_attempt(attempt)
        self.assertIsNotNone(resources.inspect_resource(key))

    def test_branch_attempt_blocks_generic_release_and_renew_until_exact_cleanup(self) -> None:
        (self.root / ".git").mkdir()
        owner = "operator:attempt-protection"
        branch = "feat/attempt-protection"
        attempt = resources.acquire_branch_mutation_attempt(
            owner,
            str(self.root),
            branch,
            operation_id="operation-a",
            attempt_id="attempt-1",
            expected_preimage_sha256="f" * 64,
            ttl_seconds=120,
        )
        key = attempt["resource_key"]
        expected_snapshot = resources._release_lease_snapshot(attempt["lease"])

        with self.assertRaisesRegex(RuntimeError, "branch mutation attempt"):
            resources.release_resources(owner, [key])
        with self.assertRaisesRegex(RuntimeError, "branch mutation attempt"):
            resources.release_resources(
                owner, [key], expected_leases=[expected_snapshot]
            )
        with self.assertRaisesRegex(RuntimeError, "branch mutation attempt"):
            resources.release_resources(
                owner, [key], force=True, expected_leases=[expected_snapshot]
            )
        with self.assertRaisesRegex(RuntimeError, "branch mutation attempt"):
            resources.renew_resources(owner, [key], ttl_seconds=120)
        with self.assertRaisesRegex(RuntimeError, "branch mutation attempt"):
            resources.renew_resources(
                owner,
                [key],
                ttl_seconds=120,
                expected_leases=[expected_snapshot],
            )
        with self.assertRaisesRegex(RuntimeError, "branch mutation attempt"):
            resources.rebind_same_owner_resources(
                owner,
                [key],
                purpose="attempt rebind must fail",
                ttl_seconds=120,
                metadata={},
                expected_current_leases=[expected_snapshot],
                expected_original_leases=[expected_snapshot],
            )
        self.assertIsNotNone(resources.inspect_resource(key))

        cleanup = resources.complete_branch_mutation_attempt(attempt)
        self.assertEqual("released", cleanup["action"])
        self.assertIsNone(resources.inspect_resource(key))

    def test_expired_same_owner_repository_reentry_binds_exact_target(self) -> None:
        (self.root / ".git").mkdir()
        key = f"repo:{self.root}"
        scope = self.scope_manifest(
            self.root, name="expired-admission-reentry", path=self.root
        )
        metadata = {
            "scope_manifest": scope,
            "scope_manifest_complete": True,
        }

        first = resources.acquire_resources(
            "owner-a",
            [key],
            purpose="stable expired repository work",
            ttl_seconds=60,
            metadata=metadata,
            admission_assessor=lambda **_kwargs: {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "read_only": True,
            },
        )
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=0 WHERE resource_key=?",
                (key,),
            )

        calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            calls.append(dict(kwargs))
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "b" * 64,
                "read_only": True,
            }

        second = resources.acquire_resources(
            "owner-a",
            [key],
            purpose="stable expired repository work",
            ttl_seconds=60,
            metadata=metadata,
            admission_assessor=assessor,
        )

        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["target_path"], scope["worktree"])
        self.assertEqual(calls[0]["branch"], scope["branch"])
        self.assertEqual(
            calls[0]["source_kind"], "expired_same_owner_lease"
        )
        self.assertEqual(calls[0]["source_id"], first["leases"][0]["metadata_sha256"])
        self.assertEqual(second["reclaimed"][0]["previous_owner_id"], "owner-a")

    def test_expired_same_owner_reentry_rejects_snapshot_drift(self) -> None:
        (self.root / ".git").mkdir()
        key = f"repo:{self.root}"
        scope = self.scope_manifest(
            self.root, name="expired-admission-race", path=self.root
        )
        metadata = {
            "scope_manifest": scope,
            "scope_manifest_complete": True,
        }
        resources.acquire_resources(
            "owner-a",
            [key],
            purpose="stable expired repository race",
            ttl_seconds=60,
            metadata=metadata,
            admission_assessor=lambda **_kwargs: {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "read_only": True,
            },
        )
        with resources._database() as connection:
            connection.execute(
                "UPDATE leases SET updated_at_unix=1, expires_at_unix=0 WHERE resource_key=?",
                (key,),
            )

        def assessor(**_kwargs: object) -> dict[str, object]:
            with resources._database() as connection:
                connection.execute(
                    "UPDATE leases SET metadata_sha256=? WHERE resource_key=?",
                    ("f" * 64, key),
                )
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "b" * 64,
                "read_only": True,
            }

        with self.assertRaisesRegex(
            RuntimeError, "changed before reacquisition"
        ):
            resources.acquire_resources(
                "owner-a",
                [key],
                purpose="stable expired repository race",
                ttl_seconds=60,
                metadata=metadata,
                admission_assessor=assessor,
            )

    def test_work_admission_metadata_counts_isolated_decision(self) -> None:
        evidence = resources._work_admission_metadata(
            [
                {
                    "decision": "isolate_and_execute",
                    "blockers": [],
                    "blocker_codes": [],
                }
            ]
        )
        self.assertEqual(evidence["assessment_count"], 1)
        self.assertEqual(evidence["decision_counts"]["isolate_and_execute"], 1)
        self.assertEqual(evidence["decision_counts"]["allow"], 0)
        self.assertEqual(evidence["blocker_count"], 0)

    def test_work_admission_metadata_is_not_caller_controlled(self) -> None:
        with self.assertRaisesRegex(ValueError, "not a public authority surface"):
            resources.acquire_resources(
                "owner-a",
                ["component:forbidden-work-admission"],
                purpose="attempt caller admission evidence",
                ttl_seconds=60,
                metadata={"work_admission": {"decision": "allow"}},
            )

    def test_broad_repository_lease_rejects_public_convergence_mode_override(self) -> None:
        (self.root / ".git").mkdir()
        scope = self.scope_manifest(
            self.root, name="convergence-override", path=self.root
        )
        assessor_calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            assessor_calls.append(dict(kwargs))
            raise AssertionError("rejected convergence metadata must not reach admission")

        with self.assertRaisesRegex(
            ValueError, "not a public authority surface"
        ):
            resources.acquire_resources(
                "owner-a",
                [f"repo:{self.root}"],
                purpose="attempt public convergence override",
                ttl_seconds=60,
                metadata={
                    "scope_manifest": scope,
                    "scope_manifest_complete": True,
                    "work_admission_mode": "convergence",
                },
                admission_assessor=assessor,
            )

        self.assertEqual(assessor_calls, [])
        self.assertIsNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_internal_convergence_mode_accepts_converge_first(self) -> None:
        (self.root / ".git").mkdir()
        calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            calls.append(dict(kwargs))
            return {
                "schema_version": 1,
                "decision": "converge_first",
                "assessment_sha256": "d" * 64,
                "blocker_codes": ["worktree-convergence-required"],
                "blockers": [
                    {
                        "code": "worktree-convergence-required",
                        "path": str(self.root / "retained"),
                        "state": "completed_retained",
                    }
                ],
                "read_only": True,
            }

        result = resources.acquire_resources(
            "owner-a",
            [f"repo:{self.root}"],
            purpose="internal convergence operation",
            ttl_seconds=60,
            admission_assessor=assessor,
            _work_admission_mode="convergence",
        )

        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["mode"], "convergence")
        self.assertEqual(result["work_admission"][0]["decision"], "converge_first")
        self.assertIsNotNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_internal_convergence_mode_rejects_reconciliation_converge_first(self) -> None:
        (self.root / ".git").mkdir()

        def assessor(**kwargs: object) -> dict[str, object]:
            self.assertEqual(kwargs["mode"], "convergence")
            return {
                "schema_version": 1,
                "decision": "converge_first",
                "assessment_sha256": "e" * 64,
                "blocker_codes": ["binding-reconciliation-blocking"],
                "blockers": [
                    {
                        "code": "binding-reconciliation-blocking",
                        "checkout_key": "checkout-a",
                        "state": "managed_lifecycle_drift",
                    }
                ],
                "read_only": True,
            }

        with self.assertRaises(work_admission.WorkAdmissionBlocked):
            resources.acquire_resources(
                "owner-a",
                [f"repo:{self.root}"],
                purpose="reject reconciliation during convergence",
                ttl_seconds=60,
                admission_assessor=assessor,
                _work_admission_mode="convergence",
            )
        self.assertIsNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_internal_convergence_mode_rejects_nonterminal_worktree(self) -> None:
        (self.root / ".git").mkdir()

        def assessor(**kwargs: object) -> dict[str, object]:
            self.assertEqual(kwargs["mode"], "convergence")
            return {
                "schema_version": 1,
                "decision": "converge_first",
                "assessment_sha256": "f" * 64,
                "blocker_codes": ["worktree-convergence-required"],
                "blockers": [
                    {
                        "code": "worktree-convergence-required",
                        "path": str(self.root / "active"),
                        "state": "managed_active_attention",
                    }
                ],
                "read_only": True,
            }

        with self.assertRaises(work_admission.WorkAdmissionBlocked):
            resources.acquire_resources(
                "owner-a",
                [f"repo:{self.root}"],
                purpose="reject nonterminal worktree during convergence",
                ttl_seconds=60,
                admission_assessor=assessor,
                _work_admission_mode="convergence",
            )
        self.assertIsNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_internal_convergence_mode_still_rejects_blocked(self) -> None:
        (self.root / ".git").mkdir()
        assessment = {
            "schema_version": 1,
            "decision": "blocked",
            "assessment_sha256": "e" * 64,
            "blocker_codes": ["dirty-worktree"],
            "blockers": [{"code": "dirty-worktree", "path": str(self.root)}],
            "read_only": True,
        }

        def assessor(**kwargs: object) -> dict[str, object]:
            self.assertEqual(kwargs["mode"], "convergence")
            raise work_admission.WorkAdmissionBlocked(assessment)

        with self.assertRaises(work_admission.WorkAdmissionBlocked):
            resources.acquire_resources(
                "owner-a",
                [f"repo:{self.root}"],
                purpose="blocked convergence operation",
                ttl_seconds=60,
                admission_assessor=assessor,
                _work_admission_mode="convergence",
            )
        self.assertIsNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_internal_work_admission_mode_rejects_unknown_value(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "_work_admission_mode must be normal or convergence"
        ):
            resources.acquire_resources(
                "owner-a",
                ["component:invalid-internal-admission-mode"],
                purpose="invalid internal mode",
                ttl_seconds=60,
                _work_admission_mode="unsafe",
            )

    def test_broad_repository_lease_without_scope_still_runs_admission(self) -> None:
        (self.root / ".git").mkdir()
        calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            calls.append(dict(kwargs))
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "blocker_codes": [],
                "blockers": [],
                "read_only": True,
            }

        result = resources.acquire_resources(
            "owner-a",
            [f"repo:{self.root}"],
            purpose="internal broad lease without scope",
            ttl_seconds=60,
            admission_assessor=assessor,
        )

        self.assertEqual(len(calls), 1)
        self.assertIsNone(calls[0]["requested_scope"])
        self.assertEqual(result["work_admission"][0]["decision"], "allow")

    def test_persisted_admission_evidence_is_bounded_for_large_inputs(self) -> None:
        (self.root / ".git").mkdir()
        scope = self.scope_manifest(
            self.root, name="large-admission", path=self.root
        )
        scope["paths"] = [
            str(self.root / f"bounded-admission-path-{index:03d}" / ("x" * 32))
            for index in range(128)
        ]
        blockers = [
            {
                "code": f"bounded-code-{index:03d}",
                "path": str(self.root / f"worktree-{index:03d}" / ("y" * 64)),
            }
            for index in range(512)
        ]

        def assessor(**_kwargs: object) -> dict[str, object]:
            return {
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "c" * 64,
                "requested_scope": scope,
                "blocker_codes": [item["code"] for item in blockers],
                "blockers": blockers,
                "read_only": True,
            }

        resources.acquire_resources(
            "owner-a",
            [f"repo:{self.root}"],
            purpose="large bounded admission evidence",
            ttl_seconds=60,
            metadata={
                "scope_manifest": scope,
                "scope_manifest_complete": True,
            },
            admission_assessor=assessor,
        )

        with resources._database() as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?",
                (f"repo:{self.root}",),
            ).fetchone()
        self.assertIsNotNone(row)
        metadata_json = row["metadata_json"]
        self.assertLessEqual(len(metadata_json.encode("utf-8")), 16 * 1024)
        metadata = json.loads(metadata_json)
        evidence = metadata["work_admission"]
        self.assertNotIn("assessments", evidence)
        self.assertEqual(evidence["assessment_count"], 1)
        self.assertRegex(evidence["assessment_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(evidence["blocker_count"], len(blockers))
        self.assertEqual(len(evidence["blocker_codes"]), 8)
        self.assertTrue(evidence["blocker_codes_truncated"])
        self.assertNotIn("requested_scope", evidence)
        self.assertNotIn("blockers", evidence)
        self.assertEqual(metadata["scope_manifest"]["paths"], scope["paths"])

    def test_broad_repository_lease_rejects_any_public_admission_mode_metadata(self) -> None:
        (self.root / ".git").mkdir()
        scope = self.scope_manifest(
            self.root, name="normal-mode-override", path=self.root
        )
        with self.assertRaisesRegex(
            ValueError, "not a public authority surface"
        ):
            resources.acquire_resources(
                "owner-a",
                [f"repo:{self.root}"],
                purpose="attempt public normal mode metadata",
                ttl_seconds=60,
                metadata={
                    "scope_manifest": scope,
                    "scope_manifest_complete": True,
                    "work_admission_mode": "normal",
                },
            )
        self.assertIsNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_broad_repository_admission_blocks_before_lease_creation(self) -> None:
        (self.root / ".git").mkdir()
        scope = self.scope_manifest(self.root, name="blocked-admission", path=self.root)
        assessment = {
            "schema_version": 1,
            "decision": "blocked",
            "blocker_codes": ["dirty-worktree"],
            "assessment_sha256": "b" * 64,
            "read_only": True,
        }

        def assessor(**_kwargs: object) -> dict[str, object]:
            raise work_admission.WorkAdmissionBlocked(assessment)

        with self.assertRaises(work_admission.WorkAdmissionBlocked):
            resources.acquire_resources(
                "owner-a",
                [f"repo:{self.root}"],
                purpose="blocked repository work",
                ttl_seconds=60,
                metadata={
                    "scope_manifest": scope,
                    "scope_manifest_complete": True,
                },
                admission_assessor=assessor,
            )
        self.assertIsNone(resources.inspect_resource(f"repo:{self.root}"))

    def test_exact_repository_scope_does_not_trigger_global_admission(self) -> None:
        (self.root / ".git").mkdir()
        called = False

        def assessor(**_kwargs: object) -> dict[str, object]:
            nonlocal called
            called = True
            raise AssertionError("exact branch work must stay on the non-conflict path")

        result = resources.acquire_resources(
            "owner-a",
            [f"repo:{self.root}:branch:feat/disjoint"],
            purpose="exact disjoint branch work",
            ttl_seconds=60,
            admission_assessor=assessor,
        )
        self.assertFalse(called)
        self.assertEqual(result["work_admission"], [])


    def _runtime_refresh_fixture(
        self,
        *,
        status: str = "deployed",
        effect_started: bool | None = None,
        resource_contract: str = "historical-five",
        persist_observation: bool = True,
        source_precondition: bool = False,
        source_precondition_drift: bool = False,
        scheduler_target_state: str | None = None,
    ) -> dict[str, object]:
        state_root = self.root / "runtime-refresh"
        attempts_root = state_root / "attempts"
        intents_root = state_root / "intents"
        observations_root = state_root / "observations"
        workspaces_root = state_root / "workspaces"
        for directory in (
            state_root,
            attempts_root,
            intents_root,
            observations_root,
            workspaces_root,
        ):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory.chmod(0o700)
        main_commit = "a" * 40
        bin_dir = self.root / "bin"
        prefix = self.root / "prefix"
        workspace = workspaces_root / main_commit
        bin_dir.mkdir(mode=0o700)
        prefix.mkdir(mode=0o700)
        resource_sets = {
            "current-three": [
                f"path:{prefix}",
                f"path:{state_root}",
                f"path:{workspace}",
            ],
            "current-mixed": [
                f"path:{prefix}",
                f"path:{state_root}",
                f"path:{workspace}",
                "service:bureau-runtime-refresh.service",
                "service:bureau-runtime-refresh.timer",
            ],
            "unsupported-mixed": [
                f"path:{prefix}",
                f"path:{state_root}",
                f"path:{workspace}",
                "component:bureau.runtime",
            ],
            "historical-five": [
                f"path:{bin_dir / 'bureau'}",
                f"path:{bin_dir / 'bureau-runtime-refresh'}",
                f"path:{prefix}",
                f"path:{state_root}",
                f"path:{workspace}",
            ],
        }
        if resource_contract not in resource_sets:
            raise ValueError(
                f"unknown runtime-refresh resource contract: {resource_contract}"
            )
        resource_keys = sorted(resource_sets[resource_contract])
        owner = "operator:test-runtime-refresh"
        task_id = "BUREAU-RUNTIME-REFRESH-TEST"
        acquired_at = int(time.time()) - 60
        with patch.object(resources, "_now", return_value=acquired_at):
            resources.acquire_resources(
                owner,
                resource_keys,
                purpose="runtime refresh fixture",
                ttl_seconds=360,
            )
        snapshots = [
            {
                field: resources.inspect_resource(key)[field]
                for field in resources.LEASE_SNAPSHOT_KEYS
            }
            for key in resource_keys
        ]
        with sqlite3.connect(self.database) as connection:
            metadata = dict(connection.execute("SELECT key,value FROM metadata"))
        lease_binding = {
            "owner_id": owner,
            "task_id": task_id,
            "resource_db": str(self.database),
            "resource_db_schema_version": metadata["schema_version"],
            "resource_lease_contract_version": metadata[
                "resource_lease_contract_version"
            ],
            "resource_keys": resource_keys,
            "min_expires_at_unix": min(item["expires_at_unix"] for item in snapshots),
            "lease_snapshots": snapshots,
            "observed_at_unix": acquired_at,
            "minimum_remaining_seconds": 30,
            "required_metadata_sha256": None,
        }
        lease_binding["lease_binding_sha256"] = (
            resources._runtime_refresh_payload_digest(
                lease_binding, "lease_binding_sha256"
            )
        )
        pull_request = {
            "number": 1,
            "url": "https://github.com/heimgewebe/bureau/pull/1",
            "head_commit": "c" * 40,
            "merge_commit": main_commit,
        }
        observation = {
            "schema_version": 1,
            "kind": "bureau_runtime_refresh_observation",
            "repository": "heimgewebe/bureau",
            "main_commit": main_commit,
            "pull_request": pull_request,
            "merged_at": "2026-08-03T08:59:00Z",
            "required_checks": ["validate (3.10)", "validate (3.12)"],
            "check_summary": {
                "validate (3.10)": {"state": "success", "observed_states": ["success"]},
                "validate (3.12)": {"state": "success", "observed_states": ["success"]},
            },
            "deployed_source_commit": "d" * 40,
            "deployed_manifest_sha256": "e" * 64,
            "lag_commits": 1,
            "status": "candidate",
            "reason_codes": [],
            "observed_at": "2026-08-03T09:00:00Z",
        }
        target_payload = {
            key: observation.get(key)
            for key in (
                "repository",
                "main_commit",
                "pull_request",
                "merged_at",
                "required_checks",
                "check_summary",
                "deployed_source_commit",
                "deployed_manifest_sha256",
                "lag_commits",
            )
        }
        if scheduler_target_state is not None:
            observation["scheduler_target_state"] = scheduler_target_state
            target_payload["scheduler_target_state"] = scheduler_target_state
        target_sha256 = hashlib.sha256(
            (
                json.dumps(
                    target_payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
        ).hexdigest()
        observation["target_sha256"] = target_sha256
        observation["observation_sha256"] = (
            resources._runtime_refresh_payload_digest(
                observation, "observation_sha256"
            )
        )
        intent = {
            "schema_version": 1,
            "kind": resources.BUREAU_RUNTIME_REFRESH_INTENT_KIND,
            "repository": "heimgewebe/bureau",
            "remote_url": "git@github.com:heimgewebe/bureau.git",
            "state_root": str(state_root),
            "workspace": str(workspace),
            "prefix": str(prefix),
            "bin_dir": str(bin_dir),
            "main_commit": main_commit,
            "target_sha256": target_sha256,
            "required_resource_keys": resource_keys,
            "pull_request": pull_request,
            "merged_at": observation["merged_at"],
            "observation_sha256": observation["observation_sha256"],
            "created_at": "2026-08-03T09:00:00Z",
            "expires_at": "2026-08-03T12:00:00Z",
            "expected_deployed_source_commit": "d" * 40,
            "expected_manifest_sha256": "e" * 64,
            "required_checks": ["validate (3.10)", "validate (3.12)"],
            "does_not_establish": ["deployment_outcome"],
        }
        if source_precondition:
            registered_manifest_sha256 = (
                "f" * 64 if source_precondition_drift else "e" * 64
            )
            intent["source_precondition"] = {
                "schema_version": 1,
                "policy": "registered-source-or-verified-target-ancestor",
                "identity_sources": [
                    "deployment-manifest.source_commit",
                    "canonical-registry.source_commit",
                ],
                "require_deployment_registry_identity_match": True,
                "registered_deployed_source_commit": "d" * 40,
                "registered_manifest_sha256": registered_manifest_sha256,
                "registered_registry_source_commit": "d" * 40,
                "ancestry_verification": "git-merge-base-is-ancestor",
                "require_target_freshness": True,
                "required_before": ["prepare-intent", "apply"],
                "fail_closed": True,
                "does_not_establish": ["future_runtime_health"],
            }
            intent["approval_task_id"] = task_id
        intent["intent_sha256"] = resources._runtime_refresh_payload_digest(
            intent, "intent_sha256"
        )
        attempt_dir = attempts_root / target_sha256
        attempt_dir.mkdir(mode=0o700)
        started = {
            "schema_version": 1,
            "kind": resources.BUREAU_RUNTIME_REFRESH_START_KIND,
            "intent_sha256": intent["intent_sha256"],
            "lease_binding": lease_binding,
            "started_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(acquired_at + 10)
            ),
            "effect_started": False,
        }
        if status != "already_current":
            started["target_sha256"] = target_sha256
            started["main_commit"] = main_commit
        started["start_sha256"] = resources._runtime_refresh_payload_digest(
            started, "start_sha256"
        )
        finished_at_unix = acquired_at + 30
        result = {
            "schema_version": 1,
            "kind": resources.BUREAU_RUNTIME_REFRESH_RESULT_KIND,
            "status": status,
            "intent_sha256": intent["intent_sha256"],
            "main_commit": main_commit,
            "lease_binding": lease_binding,
            "finished_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(finished_at_unix)
            ),
            "effect_started": (
                status == "deployed" if effect_started is None else effect_started
            ),
        }
        if status != "already_current":
            result["target_sha256"] = target_sha256
        if status == "deployed":
            result.update(
                {
                    "source_identity": {
                        "root": str(workspace),
                        "head": main_commit,
                        "origin_main": main_commit,
                        "dirty": False,
                        "detached": True,
                        "remote_url": intent["remote_url"],
                    },
                    "install_receipt": {
                        "schema_version": 1,
                        "kind": "bureau_runtime_install_receipt",
                    },
                    "readback": {
                        "source_commit": main_commit,
                        "check_valid": True,
                        "runtime_identity_valid": True,
                    },
                    "does_not_establish": [
                        "future_runtime_health",
                        "future_main_stability",
                    ],
                }
            )
        elif status == "failed":
            result.update(
                {
                    "error": {
                        "code": "runtime-approval-missing",
                        "message": "pre-effect abort",
                        "details": {},
                    },
                    "workspace_preserved": False,
                    "does_not_establish": ["future_success"],
                }
            )
        elif status == "unclear":
            result.update(
                {
                    "error": {
                        "code": "effect-timeout",
                        "message": "ambiguous",
                        "details": {},
                    },
                    "workspace_preserved": True,
                    "does_not_establish": ["safe_retry", "deployment_outcome"],
                }
            )
        result["result_sha256"] = resources._runtime_refresh_payload_digest(
            result, "result_sha256"
        )
        payloads = [
            (intents_root / f"{intent['intent_sha256']}.json", intent),
            (attempt_dir / "started.json", started),
            (attempt_dir / "result.json", result),
        ]
        if persist_observation:
            payloads.insert(
                0,
                (
                    observations_root
                    / (
                        "20260803T090000.000000Z-"
                        f"{main_commit[:12]}-{observation['observation_sha256'][:12]}.json"
                    ),
                    observation,
                ),
            )
        for path, payload in payloads:
            path.write_text(
                json.dumps(
                    payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            path.chmod(0o600)
        return {
            "state_root": state_root,
            "target_sha256": target_sha256,
            "result_sha256": result["result_sha256"],
            "result_path": attempt_dir / "result.json",
            "owner": owner,
            "resource_keys": resource_keys,
            "snapshots": snapshots,
        }

    def test_runtime_refresh_terminal_release_deployed_and_reacquires(self) -> None:
        fixture = self._runtime_refresh_fixture()
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            result = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        self.assertEqual("complete", result["state"])
        self.assertEqual(
            fixture["resource_keys"],
            [item["resource_key"] for item in result["released"]],
        )
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            replay = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        self.assertEqual("no_change", replay["state"])
        self.assertEqual(
            fixture["resource_keys"],
            [item["resource_key"] for item in replay["retained"]],
        )
        self.assertTrue(
            all(item["reason"] == "already_absent" for item in replay["retained"])
        )
        self.assertEqual([], replay["released"])
        started = time.monotonic()
        reacquired = resources.acquire_resources(
            fixture["owner"],
            fixture["resource_keys"],
            purpose="next runtime refresh",
            ttl_seconds=120,
        )
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(
            fixture["resource_keys"],
            [item["resource_key"] for item in reacquired["leases"]],
        )

    def test_runtime_refresh_terminal_release_accepts_current_three_resource_contract(self) -> None:
        fixture = self._runtime_refresh_fixture(resource_contract="current-three")
        self.assertEqual(3, len(fixture["resource_keys"]))
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            result = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        self.assertEqual("complete", result["state"])
        self.assertEqual(
            fixture["resource_keys"],
            [item["resource_key"] for item in result["released"]],
        )
        reacquired = resources.acquire_resources(
            fixture["owner"],
            fixture["resource_keys"],
            purpose="next current-contract runtime refresh",
            ttl_seconds=120,
        )
        self.assertEqual(
            fixture["resource_keys"],
            [item["resource_key"] for item in reacquired["leases"]],
        )

    def test_runtime_refresh_terminal_release_accepts_current_mixed_contract_without_observation_receipt(self) -> None:
        fixture = self._runtime_refresh_fixture(
            resource_contract="current-mixed",
            persist_observation=False,
            source_precondition=True,
        )
        self.assertTrue(
            any(key.startswith("service:") for key in fixture["resource_keys"])
        )
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            result = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        self.assertEqual("complete", result["state"])
        self.assertEqual(
            fixture["resource_keys"],
            [item["resource_key"] for item in result["released"]],
        )
        reacquired = resources.acquire_resources(
            fixture["owner"],
            fixture["resource_keys"],
            purpose="next mixed-contract runtime refresh",
            ttl_seconds=120,
        )
        self.assertEqual(
            fixture["resource_keys"],
            [item["resource_key"] for item in reacquired["leases"]],
        )

    def test_runtime_refresh_terminal_release_without_observation_requires_source_precondition(self) -> None:
        fixture = self._runtime_refresh_fixture(persist_observation=False)
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ), self.assertRaisesRegex(
            resources.nonconflict.NonConflictDenied, "source precondition is invalid"
        ):
            resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )

    def test_runtime_refresh_terminal_release_rejects_source_precondition_drift(self) -> None:
        fixture = self._runtime_refresh_fixture(
            persist_observation=False,
            source_precondition=True,
            source_precondition_drift=True,
        )
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ), self.assertRaisesRegex(
            resources.nonconflict.NonConflictDenied, "source precondition differs"
        ):
            resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )

    def test_runtime_refresh_terminal_release_rejects_unknown_resource_kind(self) -> None:
        fixture = self._runtime_refresh_fixture(resource_contract="unsupported-mixed")
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ), self.assertRaisesRegex(
            resources.nonconflict.NonConflictDenied, "unsupported resource kind"
        ):
            resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )

    def test_runtime_refresh_terminal_source_rejects_caller_subset_and_superset(self) -> None:
        fixture = self._runtime_refresh_fixture(resource_contract="current-three")
        source = {
            "kind": resources.BUREAU_RUNTIME_REFRESH_RESULT_KIND,
            "target_sha256": fixture["target_sha256"],
            "result_sha256": fixture["result_sha256"],
        }
        extra_key = f"path:{self.root / 'extra-runtime-refresh-resource'}"
        resources.acquire_resources(
            fixture["owner"],
            [extra_key],
            purpose="unbound runtime refresh resource",
            ttl_seconds=360,
        )
        extra_snapshot = {
            field: resources.inspect_resource(extra_key)[field]
            for field in resources.LEASE_SNAPSHOT_KEYS
        }
        cases = [
            (
                "subset",
                list(fixture["resource_keys"][:-1]),
                list(fixture["snapshots"][:-1]),
            ),
            (
                "superset",
                sorted([*fixture["resource_keys"], extra_key]),
                sorted(
                    [*fixture["snapshots"], extra_snapshot],
                    key=lambda item: item["resource_key"],
                ),
            ),
        ]
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            for label, resource_keys, snapshots in cases:
                with self.subTest(label=label):
                    with self.assertRaisesRegex(PermissionError, "names other resources"):
                        resources.reconcile_obsolete_path_leases(
                            owner_id=fixture["owner"],
                            resource_keys=resource_keys,
                            expected_leases=snapshots,
                            terminal_source=source,
                        )
        self.assertTrue(
            all(
                resources.inspect_resource(key) is not None
                for key in [*fixture["resource_keys"], extra_key]
            )
        )

    def test_runtime_refresh_mcp_tool_requires_operator_and_audits(self) -> None:
        target_sha256 = "a" * 64
        result_sha256 = "b" * 64
        output = {
            "state": "complete",
            "owner_id": "operator:test-runtime-refresh",
            "resource_keys": ["path:/tmp/runtime-refresh"],
            "released": [{"resource_key": "path:/tmp/runtime-refresh"}],
            "retained": [],
            "receipt_sha256": "c" * 64,
        }
        with patch.object(
            resources.operator, "_require_operator_mutation"
        ) as require_operator, patch.object(
            resources,
            "release_runtime_refresh_terminal_leases",
            return_value=output,
        ) as release, patch.object(resources.base, "_append_audit") as append_audit:
            result = resources.grabowski_runtime_refresh_lease_release(
                target_sha256=target_sha256,
                result_sha256=result_sha256,
            )
        self.assertEqual(output, result)
        require_operator.assert_called_once_with("resource_lease")
        release.assert_called_once_with(
            target_sha256=target_sha256,
            result_sha256=result_sha256,
        )
        audit = append_audit.call_args.args[0]
        self.assertEqual("runtime-refresh-lease-release", audit["operation"])
        self.assertEqual(target_sha256, audit["target_sha256"])
        self.assertEqual(result_sha256, audit["result_sha256"])
        self.assertEqual(output["receipt_sha256"], audit["receipt_sha256"])

    def test_runtime_refresh_terminal_release_accepts_already_current(self) -> None:
        fixture = self._runtime_refresh_fixture(
            status="already_current", effect_started=False
        )
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            result = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        self.assertEqual("complete", result["state"])
        self.assertEqual(
            "already_current", result["terminal_evidence"]["status"]
        )

    def _native_no_effect_fixture(self, *, routine=False, status="already_current", scheduler_target_state=None):
        fixture = self._runtime_refresh_fixture(
            status=status, effect_started=status == "deployed",
            scheduler_target_state=scheduler_target_state,
        )
        root = fixture["state_root"]
        old_path = fixture["result_path"]
        result = json.loads(old_path.read_text())
        old_intent_path = root / "intents" / (result["intent_sha256"] + ".json")
        intent = json.loads(old_intent_path.read_text())
        binding = result["lease_binding"]
        if routine:
            intent["authority_mode"] = "reserved_executor"
        else:
            intent["approval_task_id"] = binding["task_id"]
        intent["intent_sha256"] = resources._runtime_refresh_payload_digest(intent, "intent_sha256")
        intent_path = root / "intents" / (intent["intent_sha256"] + ".json")
        old_intent_path.unlink()
        intent_path.write_text(json.dumps(intent))
        intent_path.chmod(0o600)
        owner = "runtime-refresh:" + intent["intent_sha256"][:16]
        executor_id = "6" * 24
        unit = f"grabowski-task-{executor_id}-a1.service"
        resources.release_resources(
            fixture["owner"], fixture["resource_keys"], expected_leases=fixture["snapshots"],
        )
        with patch.object(resources, "_now", return_value=binding["observed_at_unix"]):
            resources.acquire_resources(
                owner, fixture["resource_keys"], purpose="native no-effect fixture", ttl_seconds=360,
                metadata={**({} if routine else {"approval_task_id": binding["task_id"]}),
                          "intent_sha256": intent["intent_sha256"]},
            )
            plan = resources.prepare_runtime_refresh_executor_lease_binding(
                owner, fixture["resource_keys"], unit,
                minimum_remaining_seconds=30,
                expected_approval_task_id=None if routine else binding["task_id"],
                expected_intent_sha256=intent["intent_sha256"],
            )
            bound = resources.bind_runtime_refresh_executor_leases(
                owner, fixture["resource_keys"], unit, minimum_remaining_seconds=30,
                prepared_binding=plan,
            )
        snapshots = [
            {field: resources.inspect_resource(key)[field] for field in resources.LEASE_SNAPSHOT_KEYS}
            for key in fixture["resource_keys"]
        ]
        self.assertEqual(plan["bound_leases"], bound["bound_leases"])
        self.assertEqual(
            [{field: row[field] for field in resources.LEASE_SNAPSHOT_KEYS}
             for row in bound["bound_leases"]], snapshots,
        )
        required_metadata = {"executor_unit": unit}
        if routine:
            required_metadata["intent_sha256"] = intent["intent_sha256"]
        binding.update(
            owner_id=owner, lease_snapshots=snapshots,
            task_id=executor_id if routine else binding["task_id"],
            min_expires_at_unix=min(row["expires_at_unix"] for row in snapshots),
            required_metadata_sha256=resources._metadata(required_metadata)[1],
        )
        binding["lease_binding_sha256"] = resources._runtime_refresh_payload_digest(binding, "lease_binding_sha256")
        result.update(
            intent_sha256=intent["intent_sha256"], target_sha256=intent["target_sha256"],
            execution_context_preflight={"systemd_unit": unit},
            scheduler={"kind": "bureau_runtime_scheduler_readback",
                       "source_commit": intent["main_commit"], "authoritative": True},
            manifest_sha256="7" * 64,
            authority_task_spec={"task_id": binding["task_id"], "target_binding_receipt": {
                "task_id": binding["task_id"], "intent_sha256": intent["intent_sha256"],
                "target_sha256": intent["target_sha256"],
            }},
        )
        if routine:
            result.pop("authority_task_spec")
            context = result["execution_context_preflight"]
            context["execution_context_sha256"] = resources._runtime_refresh_payload_digest(
                context, "execution_context_sha256",
            )
        result["result_sha256"] = resources._runtime_refresh_payload_digest(result, "result_sha256")
        started_path = old_path.parent / "started.json"
        if status == "already_current":
            old_path.unlink()
            started_path.unlink()
            no_effect_root = root / "no-effect-results"
            no_effect_root.mkdir(mode=0o700)
            path = no_effect_root / (intent["intent_sha256"] + ".json")
        else:
            started = json.loads(started_path.read_text())
            started.update(intent_sha256=intent["intent_sha256"], lease_binding=binding,
                           execution_context_preflight=result["execution_context_preflight"])
            started["start_sha256"] = resources._runtime_refresh_payload_digest(started, "start_sha256")
            started_path.write_text(json.dumps(started))
            path = old_path
        path.write_text(json.dumps(result))
        path.chmod(0o600)
        record = {
            "task_id": executor_id, "unit": unit, "authoritative_unit": unit,
            "state": "failed" if status == "failed" else "completed",
            "attempt": 1, "resume_policy": "never",
            "argv_json": json.dumps([
                sys.executable, "-m", "grabowski_bureau_runtime_refresh_executor",
                "--intent", str(intent_path), "--expected-intent-sha256", intent["intent_sha256"],
                "--lease-owner", owner,
                *([] if routine else ["--lease-task-id", binding["task_id"]]),
            ]),
        }
        if routine:
            import grabowski_tasks as tasks
            launch_binding = {
                "schema_version": 1,
                "kind": "grabowski_bureau_runtime_refresh_prelaunch_lease_binding",
                "intent_sha256": intent["intent_sha256"],
                "executor_unit": unit,
                "resource_count": len(fixture["resource_keys"]),
                "resource_keys_sha256": tasks._sha256_json(fixture["resource_keys"]),
                "bound_leases": snapshots,
            }
            launch_binding["evidence_sha256"] = tasks._sha256_json(launch_binding)
            record.update(host="heim-pc", cwd=str(tasks.operator.HOME),
                          execution_backend="systemd-user", systemd_scope="user",
                          argv_sha256=tasks._sha256_json(json.loads(record["argv_json"])),
                          launcher_json=json.dumps({"runtime_refresh_executor_lease_binding": launch_binding}))
        fixture.update(owner=owner, snapshots=snapshots, result_path=path,
                       result_sha256=result["result_sha256"], intent_sha256=intent["intent_sha256"],
                       record=record, attempt_dir=old_path.parent)
        return fixture

    def _native_no_effect_context(self, fixture):
        from contextlib import ExitStack
        import grabowski_tasks as tasks
        import grabowski_task_attention as attention
        import grabowski_bureau_runtime_refresh_executor as executor
        stack = ExitStack()
        stack.enter_context(patch.object(resources, "BUREAU_RUNTIME_REFRESH_STATE_ROOT", fixture["state_root"]))
        stack.enter_context(patch.object(executor, "CANONICAL_INTENTS_ROOT", fixture["state_root"] / "intents"))
        stack.enter_context(patch.object(tasks, "_row_raw", return_value=fixture["record"]))
        stack.enter_context(patch.object(attention, "terminal_closeout_plan", return_value={
            "terminal": True, "lifecycle_evidence_valid": True,
        }))
        return stack

    def _release_native_no_effect(self, fixture):
        return resources.release_runtime_refresh_terminal_leases(
            target_sha256=fixture["target_sha256"], result_sha256=fixture["result_sha256"],
            intent_sha256=fixture["intent_sha256"],
        )

    def test_runtime_refresh_native_no_effect_release_and_replay(self):
        fixture = self._native_no_effect_fixture()
        with self._native_no_effect_context(fixture):
            released = self._release_native_no_effect(fixture)
            self.assertEqual("complete", released["state"])
            self.assertEqual("already_current", released["terminal_evidence"]["status"])
            self.assertIsNone(released["terminal_evidence"]["started_at_unix"])
            replay = self._release_native_no_effect(fixture)
            self.assertEqual("no_change", replay["state"])
        self.assertTrue(all(resources.inspect_resource(key) is None for key in fixture["resource_keys"]))

    def test_runtime_refresh_routine_no_effect_releases_native_binding(self):
        fixture = self._native_no_effect_fixture(routine=True)
        with self._native_no_effect_context(fixture):
            released = self._release_native_no_effect(fixture)
            self.assertEqual("complete", released["state"])
            self.assertEqual(fixture["record"]["task_id"], released["terminal_evidence"]["task_id"])
            self.assertEqual("no_change", self._release_native_no_effect(fixture)["state"])

    def test_runtime_refresh_routine_deployed_releases_native_binding(self):
        fixture = self._native_no_effect_fixture(routine=True, status="deployed")
        with self._native_no_effect_context(fixture):
            released = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"], result_sha256=fixture["result_sha256"],
            )
            self.assertEqual("complete", released["state"])
            self.assertEqual("deployed", released["terminal_evidence"]["status"])
            self.assertEqual(fixture["record"]["task_id"], released["terminal_evidence"]["task_id"])

    def test_runtime_refresh_routine_scheduler_bound_deployed_releases(self):
        fixture = self._native_no_effect_fixture(
            routine=True, status="deployed", scheduler_target_state="source-not-current",
        )
        with self._native_no_effect_context(fixture):
            released = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"], result_sha256=fixture["result_sha256"],
            )
            self.assertEqual("complete", released["state"])
            self.assertEqual("deployed", released["terminal_evidence"]["status"])
            replay = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"], result_sha256=fixture["result_sha256"],
            )
            self.assertEqual("no_change", replay["state"])

    def test_runtime_refresh_routine_failed_receipt_releases_native_binding(self):
        fixture = self._native_no_effect_fixture(routine=True, status="failed")
        with self._native_no_effect_context(fixture):
            released = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"], result_sha256=fixture["result_sha256"],
            )
            self.assertEqual("complete", released["state"])
            self.assertEqual("failed", released["terminal_evidence"]["status"])

    def test_runtime_refresh_routine_interrupted_after_valid_result_can_release(self):
        fixture = self._native_no_effect_fixture(routine=True, status="deployed")
        fixture["record"]["state"] = "timed_out"
        with self._native_no_effect_context(fixture):
            released = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"], result_sha256=fixture["result_sha256"],
            )
            self.assertEqual("complete", released["state"])

    def test_runtime_refresh_routine_failed_receipt_refuses_completed_executor(self):
        fixture = self._native_no_effect_fixture(routine=True, status="failed")
        fixture["record"]["state"] = "completed"
        with self._native_no_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "not proven successfully terminal"):
                resources.release_runtime_refresh_terminal_leases(
                    target_sha256=fixture["target_sha256"], result_sha256=fixture["result_sha256"],
                )
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_routine_malformed_launcher_denies_structurally(self):
        fixture = self._native_no_effect_fixture(routine=True)
        for value in (None, "not-json", "[]"):
            with self.subTest(value=value):
                fixture["record"]["launcher_json"] = value
                with self._native_no_effect_context(fixture):
                    with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "lifecycle is unavailable"):
                        self._release_native_no_effect(fixture)
                self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))
        fixture["record"].pop("launcher_json")
        with self._native_no_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "lifecycle is unavailable"):
                self._release_native_no_effect(fixture)

    def test_runtime_refresh_routine_refuses_unbound_launch(self):
        fixture = self._native_no_effect_fixture(routine=True)
        fixture["record"]["launcher_json"] = "{}"
        with self._native_no_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "lease evidence differs"):
                self._release_native_no_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_native_no_effect_refuses_conflicting_start(self):
        fixture = self._native_no_effect_fixture()
        (fixture["attempt_dir"] / "started.json").write_text("{}")
        with self._native_no_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "conflicts with effect attempt"):
                self._release_native_no_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_native_no_effect_refuses_wrong_executor(self):
        fixture = self._native_no_effect_fixture()
        fixture["record"]["state"] = "running"
        with self._native_no_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "not proven successfully terminal"):
                self._release_native_no_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_native_no_effect_refuses_result_digest_drift(self):
        fixture = self._native_no_effect_fixture()
        fixture["result_sha256"] = "9" * 64
        with self._native_no_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "identity changed"):
                self._release_native_no_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def _terminal_pre_effect_fixture(self, *, main_drift=False):
        import grabowski_tasks as tasks
        import grabowski_bureau_runtime_refresh_executor as executor
        fixture = self._native_no_effect_fixture()
        fixture["result_path"].unlink()
        record = fixture["record"]
        argv = json.loads(record["argv_json"])
        binding = {
            "schema_version": 1,
            "kind": "grabowski_bureau_runtime_refresh_prelaunch_lease_binding",
            "intent_sha256": fixture["intent_sha256"],
            "executor_unit": record["unit"],
            "resource_count": len(fixture["resource_keys"]),
            "resource_keys_sha256": tasks._sha256_json(fixture["resource_keys"]),
            "bound_leases": fixture["snapshots"],
        }
        binding["evidence_sha256"] = tasks._sha256_json(binding)
        record.update(state="failed", host="heim-pc", cwd=str(tasks.operator.HOME),
                      execution_backend="systemd-user", systemd_scope="user",
                      argv_sha256=tasks._sha256_json(argv),
                      launcher_json=json.dumps({"runtime_refresh_executor_lease_binding": binding}))
        outcome = {"schema_version": 2, "observed_at_unix": int(time.time()),
                   "observation": {"properties": {"ActiveState": "failed", "Result": "exit-code",
                                                   "ExecMainCode": "1", "ExecMainStatus": "2"}}}
        authority = {"revision": 7, "spec_sha256": "a" * 64, "execution_contract_sha256": "b" * 64}
        if main_drift:
            identity = {"schema_version": 1, "task_id": record["task_id"],
                        "systemd_unit": record["unit"], "execution_backend": "systemd-user"}
            identity["task_identity_sha256"] = executor._sha256_json(identity)
            intent = json.loads((fixture["state_root"] / "intents" / (fixture["intent_sha256"] + ".json")).read_text())
            preflight = {"schema_version": 1, "kind": "grabowski_bureau_runtime_refresh_execution_context_preflight",
                         "intent_sha256": fixture["intent_sha256"], "target_sha256": fixture["target_sha256"],
                         "approval_task_id": intent["approval_task_id"], "writable": True,
                         "authority_revision": authority["revision"], "authority_spec_sha256": authority["spec_sha256"],
                         "execution_contract_sha256": authority["execution_contract_sha256"], "task_identity": identity}
            preflight["execution_context_sha256"] = executor._sha256_json(preflight)
            lines = [preflight, {"schema_version": 1, "kind": "bureau_runtime_refresh_error", "status": "blocked",
                                "error": {"code": "main-drift", "message": "GitHub main changed after intent creation",
                                          "details": {}}}]
        else:
            lines = [{"schema_version": 1, "kind": "grabowski_bureau_runtime_refresh_executor_failure",
                      "status": "blocked_before_apply", "error": "mutation root is not writable"}]
        output = {"output_reader": "local-descriptor-v1", "stdout_truncated": False, "stderr_truncated": False,
                  "stdout": "\n".join(json.dumps(line) for line in lines), "stderr": ""}
        fixture.update(outcome=outcome, outcome_sha="e" * 64, output=output, authority=authority)
        return fixture

    def _terminal_pre_effect_context(self, fixture):
        import grabowski_tasks as tasks
        import grabowski_task_attention as attention
        import grabowski_bureau_runtime_refresh_executor as executor
        stack = self._native_no_effect_context(fixture)
        stack.enter_context(patch.object(executor, "CANONICAL_STATE_ROOT", fixture["state_root"]))
        stack.enter_context(patch.object(attention, "_read_valid_outcome", return_value=(
            fixture["outcome"], fixture["outcome_sha"], "d" * 64)))
        stack.enter_context(patch.object(tasks, "_read_local_task_output_files", return_value=fixture["output"]))
        stack.enter_context(patch.object(executor, "validate_authority_execution_contract", return_value=fixture["authority"]))
        return stack

    def _release_terminal_pre_effect(self, fixture):
        return resources.release_runtime_refresh_terminal_leases(
            target_sha256=fixture["target_sha256"], intent_sha256=fixture["intent_sha256"],
            executor_task_id=fixture["record"]["task_id"], outcome_receipt_sha256=fixture["outcome_sha"],
        )

    def test_runtime_refresh_terminal_pre_effect_releases_exact_bound_snapshots(self):
        fixture = self._terminal_pre_effect_fixture()
        with self._terminal_pre_effect_context(fixture):
            receipt = self._release_terminal_pre_effect(fixture)
            self.assertEqual("complete", receipt["state"])
            self.assertEqual("blocked_before_apply", receipt["terminal_evidence"]["reason_code"])
            self.assertEqual("no_change", self._release_terminal_pre_effect(fixture)["state"])
        self.assertFalse(fixture["result_path"].exists())
        self.assertFalse((fixture["attempt_dir"] / "started.json").exists())
        self.assertTrue(all(resources.inspect_resource(key) is None for key in fixture["resource_keys"]))

    def test_runtime_refresh_terminal_main_drift_releases_only_with_original_authority(self):
        fixture = self._terminal_pre_effect_fixture(main_drift=True)
        with self._terminal_pre_effect_context(fixture):
            receipt = self._release_terminal_pre_effect(fixture)
        self.assertEqual("complete", receipt["state"])
        self.assertEqual("main-drift", receipt["terminal_evidence"]["reason_code"])

    def test_runtime_refresh_terminal_main_drift_rejects_authority_drift(self):
        fixture = self._terminal_pre_effect_fixture(main_drift=True)
        fixture["authority"]["revision"] += 1
        with self._terminal_pre_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "does not prove"):
                self._release_terminal_pre_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_terminal_pre_effect_rejects_missing_or_generic_output(self):
        fixture = self._terminal_pre_effect_fixture()
        for value in ("", '{"status":"failed"}'):
            fixture["output"]["stdout"] = value
            with self._terminal_pre_effect_context(fixture):
                with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "does not prove"):
                    self._release_terminal_pre_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_terminal_pre_effect_rejects_native_attempt(self):
        fixture = self._terminal_pre_effect_fixture()
        (fixture["attempt_dir"] / "started.json").write_text("{}")
        with self._terminal_pre_effect_context(fixture):
            with self.assertRaisesRegex(resources.nonconflict.NonConflictDenied, "conflicts with attempt ledger"):
                self._release_terminal_pre_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_terminal_pre_effect_rejects_missing_bound_snapshot(self):
        fixture = self._terminal_pre_effect_fixture()
        import grabowski_tasks as tasks
        launcher = json.loads(fixture["record"]["launcher_json"])
        binding = launcher["runtime_refresh_executor_lease_binding"]
        binding.pop("bound_leases")
        binding.pop("evidence_sha256")
        binding["evidence_sha256"] = tasks._sha256_json(binding)
        fixture["record"]["launcher_json"] = json.dumps(launcher)
        with self._terminal_pre_effect_context(fixture):
            with self.assertRaisesRegex(ValueError, "one snapshot per resource"):
                self._release_terminal_pre_effect(fixture)
        self.assertTrue(all(resources.inspect_resource(key) is not None for key in fixture["resource_keys"]))

    def test_runtime_refresh_terminal_pre_effect_preserves_foreign_lease(self):
        fixture = self._terminal_pre_effect_fixture()
        key = fixture["resource_keys"][0]
        resources.release_resources(fixture["owner"], [key], expected_leases=[fixture["snapshots"][0]])
        resources.acquire_resources("operator:foreign", [key], purpose="foreign work", ttl_seconds=360)
        with self._terminal_pre_effect_context(fixture):
            receipt = self._release_terminal_pre_effect(fixture)
        self.assertEqual("partial", receipt["state"])
        self.assertEqual("operator:foreign", resources.inspect_resource(key)["owner_id"])
        self.assertTrue(any(row["reason"] == "owner_changed" for row in receipt["retained"]))

    def test_runtime_refresh_terminal_release_accepts_pre_effect_failure(self) -> None:
        fixture = self._runtime_refresh_fixture(status="failed", effect_started=False)
        source = {
            "kind": resources.BUREAU_RUNTIME_REFRESH_RESULT_KIND,
            "target_sha256": fixture["target_sha256"],
            "result_sha256": fixture["result_sha256"],
        }
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            result = resources.reconcile_obsolete_path_leases(
                owner_id=fixture["owner"],
                resource_keys=fixture["resource_keys"],
                expected_leases=fixture["snapshots"],
                terminal_source=source,
            )
        self.assertEqual("complete", result["state"])
        self.assertEqual("failed", result["terminal_evidence"]["status"])

    def test_runtime_refresh_terminal_release_rejects_unclear_and_missing_result(self) -> None:
        fixture = self._runtime_refresh_fixture(status="unclear", effect_started=True)
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            with self.assertRaisesRegex(
                resources.nonconflict.NonConflictDenied,
                "unclear or not explicitly terminal",
            ):
                resources.release_runtime_refresh_terminal_leases(
                    target_sha256=fixture["target_sha256"],
                    result_sha256=fixture["result_sha256"],
                )
            Path(fixture["result_path"]).unlink()
            with self.assertRaisesRegex(
                resources.nonconflict.NonConflictDenied,
                "result or start receipt is absent",
            ):
                resources.release_runtime_refresh_terminal_leases(
                    target_sha256=fixture["target_sha256"],
                    result_sha256=fixture["result_sha256"],
                )
        self.assertTrue(
            all(
                resources.inspect_resource(key) is not None
                for key in fixture["resource_keys"]
            )
        )

    def test_runtime_refresh_terminal_release_rejects_tamper(self) -> None:
        fixture = self._runtime_refresh_fixture()
        result_path = Path(fixture["result_path"])
        payload = json.loads(result_path.read_text())
        payload["main_commit"] = "f" * 40
        result_path.write_text(json.dumps(payload) + "\n")
        result_path.chmod(0o600)
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ), self.assertRaisesRegex(
            resources.nonconflict.NonConflictDenied, "result digest is invalid"
        ):
            resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        self.assertTrue(
            all(
                resources.inspect_resource(key) is not None
                for key in fixture["resource_keys"]
            )
        )

    def test_runtime_refresh_terminal_release_rejects_target_tamper(self) -> None:
        fixture = self._runtime_refresh_fixture()
        observations = list(
            (Path(fixture["state_root"]) / "observations").glob("*.json")
        )
        self.assertEqual(1, len(observations))
        payload = json.loads(observations[0].read_text())
        payload["lag_commits"] = 2
        payload["observation_sha256"] = (
            resources._runtime_refresh_payload_digest(
                payload, "observation_sha256"
            )
        )
        observations[0].write_text(
            json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
        )
        observations[0].chmod(0o600)
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ), self.assertRaisesRegex(
            resources.nonconflict.NonConflictDenied,
            "observation identity changed|observation receipt is absent or ambiguous|target digest is invalid",
        ):
            resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        self.assertTrue(
            all(
                resources.inspect_resource(key) is not None
                for key in fixture["resource_keys"]
            )
        )

    def test_runtime_refresh_terminal_release_retains_changed_and_foreign_leases(self) -> None:
        fixture = self._runtime_refresh_fixture()
        changed_key, foreign_key = fixture["resource_keys"][:2]
        resources.renew_resources(fixture["owner"], [changed_key], ttl_seconds=600)
        resources.release_resources(fixture["owner"], [foreign_key])
        resources.acquire_resources(
            "operator:foreign-runtime-refresh",
            [foreign_key],
            purpose="foreign replacement",
            ttl_seconds=600,
        )
        with patch.object(
            resources,
            "BUREAU_RUNTIME_REFRESH_STATE_ROOT",
            fixture["state_root"],
        ):
            result = resources.release_runtime_refresh_terminal_leases(
                target_sha256=fixture["target_sha256"],
                result_sha256=fixture["result_sha256"],
            )
        retained = {item["resource_key"]: item["reason"] for item in result["retained"]}
        self.assertEqual("lease_snapshot_changed", retained[changed_key])
        self.assertEqual("owner_changed", retained[foreign_key])
        self.assertEqual(
            "operator:foreign-runtime-refresh",
            resources.inspect_resource(foreign_key)["owner_id"],
        )

    def test_runtime_refresh_executor_bind_and_unbind_restore_exact_leases(self) -> None:
        owner = "runtime-refresh:test-prelaunch"
        keys = ["component:runtime-refresh-a", "component:runtime-refresh-b"]
        metadata = {"approval_task_id": "TASK-RUNTIME", "target_sha256": "a" * 64}
        acquired = resources.acquire_resources(
            owner,
            keys,
            purpose="runtime refresh prelaunch",
            ttl_seconds=1200,
            metadata=metadata,
        )
        original = acquired["leases"]
        unit = "grabowski-task-" + "1" * 24 + "-a1.service"

        binding = resources.bind_runtime_refresh_executor_leases(
            owner, keys, unit, minimum_remaining_seconds=600
        )

        self.assertEqual(original, binding["original_leases"])
        self.assertEqual(unit, binding["executor_unit"])
        self.assertEqual(sorted(keys), binding["resource_keys"])
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT * FROM leases ORDER BY resource_key"
            ).fetchall()
        self.assertEqual(2, len(rows))
        original_by_key = {item["resource_key"]: item for item in original}
        for row in rows:
            before = original_by_key[row["resource_key"]]
            persisted = json.loads(row["metadata_json"])
            self.assertEqual({**metadata, "executor_unit": unit}, persisted)
            self.assertEqual(before["owner_id"], row["owner_id"])
            self.assertEqual(before["purpose"], row["purpose"])
            self.assertEqual(before["acquired_at_unix"], row["acquired_at_unix"])
            self.assertEqual(before["expires_at_unix"], row["expires_at_unix"])

        compensation = resources.unbind_runtime_refresh_executor_leases(binding)

        self.assertTrue(compensation["snapshot_guarded"])
        self.assertEqual(original, compensation["restored_leases"])
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            restored_rows = connection.execute(
                "SELECT * FROM leases ORDER BY resource_key"
            ).fetchall()
        self.assertEqual(original, [resources._public(row) for row in restored_rows])
        self.assertEqual(
            [metadata, metadata],
            [json.loads(row["metadata_json"]) for row in restored_rows],
        )

    def test_runtime_refresh_executor_bind_is_atomic_for_missing_owner_and_ttl(self) -> None:
        owner = "runtime-refresh:test-prelaunch"
        first = "component:runtime-refresh-first"
        second = "component:runtime-refresh-second"
        unit = "grabowski-task-" + "2" * 24 + "-a1.service"
        with self.assertRaisesRegex(ValueError, "must not be empty"):
            resources.bind_runtime_refresh_executor_leases(owner, [], unit)
        acquired = resources.acquire_resources(
            owner,
            [first],
            purpose="runtime refresh prelaunch",
            ttl_seconds=1200,
            metadata={"marker": "original"},
        )
        original = acquired["leases"][0]
        with self.assertRaises(resources.ResourceLeaseMissing):
            resources.bind_runtime_refresh_executor_leases(owner, [first, second], unit)
        self.assertEqual(original, resources.inspect_resource(first))

        resources.acquire_resources(
            "runtime-refresh:foreign",
            [second],
            purpose="foreign runtime refresh",
            ttl_seconds=1200,
        )
        with self.assertRaises(PermissionError):
            resources.bind_runtime_refresh_executor_leases(owner, [first, second], unit)
        self.assertEqual(original, resources.inspect_resource(first))

        short = "component:runtime-refresh-short"
        short_acquired = resources.acquire_resources(
            owner,
            [short],
            purpose="short runtime refresh",
            ttl_seconds=120,
            metadata={"marker": "short"},
        )["leases"][0]
        with self.assertRaises(resources.ResourceLeaseExpired):
            resources.bind_runtime_refresh_executor_leases(
                owner, [short], unit, minimum_remaining_seconds=600
            )
        self.assertEqual(short_acquired, resources.inspect_resource(short))

    def test_runtime_refresh_executor_bind_rejects_existing_unit_and_branch_attempt(self) -> None:
        owner = "runtime-refresh:test-prelaunch"
        unit = "grabowski-task-" + "3" * 24 + "-a1.service"
        already = "component:runtime-refresh-already-bound"
        resources.acquire_resources(
            owner,
            [already],
            purpose="already bound runtime refresh",
            ttl_seconds=1200,
            metadata={"executor_unit": unit},
        )
        with self.assertRaisesRegex(RuntimeError, "already unit-bound"):
            resources.bind_runtime_refresh_executor_leases(owner, [already], unit)

        branch_key = "component:runtime-refresh-branch-attempt"
        resources.acquire_resources(
            owner,
            [branch_key],
            purpose="branch attempt shaped lease",
            ttl_seconds=1200,
            metadata={resources.BRANCH_MUTATION_ATTEMPT_METADATA_KEY: {"marker": True}},
        )
        with self.assertRaisesRegex(RuntimeError, "branch-attempt lease"):
            resources.bind_runtime_refresh_executor_leases(owner, [branch_key], unit)

    def test_runtime_refresh_executor_unbind_rejects_snapshot_drift(self) -> None:
        owner = "runtime-refresh:test-prelaunch"
        key = "component:runtime-refresh-drift"
        unit = "grabowski-task-" + "4" * 24 + "-a1.service"
        resources.acquire_resources(
            owner,
            [key],
            purpose="runtime refresh drift",
            ttl_seconds=1200,
            metadata={"marker": "stable"},
        )
        binding = resources.bind_runtime_refresh_executor_leases(owner, [key], unit)
        resources.renew_resources(owner, [key], ttl_seconds=1800)
        with self.assertRaisesRegex(RuntimeError, "changed before compensation"):
            resources.unbind_runtime_refresh_executor_leases(binding)
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertEqual(unit, json.loads(row[0])["executor_unit"])

    def test_runtime_refresh_executor_bind_has_single_concurrent_winner(self) -> None:
        owner = "runtime-refresh:test-prelaunch"
        key = "component:runtime-refresh-race"
        resources.acquire_resources(
            owner,
            [key],
            purpose="runtime refresh race",
            ttl_seconds=1200,
            metadata={"marker": "race"},
        )
        units = [
            "grabowski-task-" + "5" * 24 + "-a1.service",
            "grabowski-task-" + "6" * 24 + "-a1.service",
        ]
        barrier = threading.Barrier(2)
        outcomes: list[tuple[str, str]] = []
        lock = threading.Lock()

        def bind(unit: str) -> None:
            barrier.wait()
            try:
                result = resources.bind_runtime_refresh_executor_leases(owner, [key], unit)
            except Exception as exc:
                outcome = ("blocked", type(exc).__name__)
            else:
                outcome = ("bound", result["executor_unit"])
            with lock:
                outcomes.append(outcome)

        threads = [threading.Thread(target=bind, args=(unit,)) for unit in units]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(1, sum(item[0] == "bound" for item in outcomes))
        self.assertEqual(1, sum(item[0] == "blocked" for item in outcomes))
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertIn(json.loads(row[0])["executor_unit"], units)


    def test_runtime_refresh_executor_bind_rejects_corrupt_lease_integrity(self) -> None:
        owner = "runtime-refresh:test-prelaunch"
        key = "component:runtime-refresh-corrupt"
        unit = "grabowski-task-" + "7" * 24 + "-a1.service"
        original = resources.acquire_resources(
            owner,
            [key],
            purpose="runtime refresh corrupt lease",
            ttl_seconds=1200,
            metadata={"marker": "stable"},
        )["leases"][0]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE leases SET metadata_json=? WHERE resource_key=?",
                (json.dumps({"marker": "tampered"}), key),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "metadata integrity mismatch"):
            resources.bind_runtime_refresh_executor_leases(owner, [key], unit)
        current = resources.inspect_resource(key)
        self.assertEqual(original["metadata_sha256"], current["metadata_sha256"])
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertEqual({"marker": "tampered"}, json.loads(row[0]))

        with sqlite3.connect(self.database) as connection:
            metadata_json, metadata_sha256 = resources._metadata({"marker": "stable"})
            connection.execute(
                "UPDATE leases SET metadata_json=?, metadata_sha256=?, updated_at_unix=expires_at_unix "
                "WHERE resource_key=?",
                (metadata_json, metadata_sha256, key),
            )
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "timestamps are inconsistent"):
            resources.bind_runtime_refresh_executor_leases(owner, [key], unit)

    def test_runtime_refresh_executor_unbind_rejects_tampered_binding_receipt(self) -> None:
        owner = "runtime-refresh:test-prelaunch"
        key = "component:runtime-refresh-receipt-tamper"
        unit = "grabowski-task-" + "8" * 24 + "-a1.service"
        resources.acquire_resources(
            owner,
            [key],
            purpose="runtime refresh receipt tamper",
            ttl_seconds=1200,
            metadata={"marker": "bound"},
        )
        binding = resources.bind_runtime_refresh_executor_leases(owner, [key], unit)
        tampered = dict(binding)
        tampered["minimum_remaining_seconds"] = 601
        with self.assertRaisesRegex(ValueError, "binding digest is invalid"):
            resources.unbind_runtime_refresh_executor_leases(tampered)
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertEqual(unit, json.loads(row[0])["executor_unit"])


    def test_runtime_refresh_executor_prepared_binding_is_cas_and_recoverable(self) -> None:
        owner = "runtime-refresh:test-prepared"
        keys = ["component:runtime-refresh-prepared-a", "component:runtime-refresh-prepared-b"]
        unit = "grabowski-task-" + "9" * 24 + "-a1.service"
        original = resources.acquire_resources(
            owner,
            keys,
            purpose="runtime refresh prepared",
            ttl_seconds=1200,
            metadata={"marker": "prepared"},
        )["leases"]

        plan = resources.prepare_runtime_refresh_executor_lease_binding(
            owner, keys, unit, minimum_remaining_seconds=600
        )
        self.assertEqual(original, plan["original_leases"])
        self.assertEqual(unit, plan["executor_unit"])
        self.assertEqual(keys, plan["resource_keys"])

        binding = resources.bind_runtime_refresh_executor_leases(
            owner,
            keys,
            unit,
            minimum_remaining_seconds=600,
            prepared_binding=plan,
        )
        self.assertEqual(plan["bound_leases"], binding["bound_leases"])
        self.assertEqual(plan["bind_at_unix"], binding["bound_at_unix"])

        recovery = resources.restore_runtime_refresh_executor_lease_binding_plan(plan)
        self.assertEqual("restored", recovery["action"])
        self.assertTrue(recovery["snapshot_guarded"])
        self.assertEqual(keys, recovery["restored_keys"])
        self.assertEqual(
            original,
            [resources.inspect_resource(key) for key in keys],
        )

    def test_runtime_refresh_executor_prepared_binding_rejects_prebind_drift(self) -> None:
        owner = "runtime-refresh:test-prepared-drift"
        key = "component:runtime-refresh-prepared-drift"
        unit = "grabowski-task-" + "a" * 24 + "-a1.service"
        resources.acquire_resources(
            owner,
            [key],
            purpose="runtime refresh prepared drift",
            ttl_seconds=1200,
            metadata={"marker": "stable"},
        )
        plan = resources.prepare_runtime_refresh_executor_lease_binding(owner, [key], unit)
        resources.renew_resources(owner, [key], ttl_seconds=1800)

        with self.assertRaisesRegex(RuntimeError, "changed after durable prepare"):
            resources.bind_runtime_refresh_executor_leases(
                owner, [key], unit, prepared_binding=plan
            )
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertNotIn("executor_unit", json.loads(row[0]))

    def test_runtime_refresh_executor_prepare_rejects_authority_metadata_mismatch(self) -> None:
        owner = "runtime-refresh:test-authority-metadata"
        approval_task_id = "BUREAU-RUNTIME-REFRESH-TEST"
        intent_sha256 = "d" * 64
        unit = "grabowski-task-" + "d" * 24 + "-a1.service"
        cases = (
            ({"intent_sha256": intent_sha256}, "missing-approval"),
            (
                {
                    "approval_task_id": approval_task_id,
                    "intent_sha256": "e" * 64,
                },
                "wrong-intent",
            ),
        )
        for metadata, suffix in cases:
            key = f"component:runtime-refresh-authority-{suffix}"
            original = resources.acquire_resources(
                owner,
                [key],
                purpose="runtime refresh authority metadata",
                ttl_seconds=1200,
                metadata=metadata,
            )["leases"][0]
            with self.assertRaisesRegex(PermissionError, "authority metadata mismatch"):
                resources.prepare_runtime_refresh_executor_lease_binding(
                    owner,
                    [key],
                    unit,
                    expected_approval_task_id=approval_task_id,
                    expected_intent_sha256=intent_sha256,
                )
            self.assertEqual(original, resources.inspect_resource(key))
            with sqlite3.connect(self.database) as connection:
                row = connection.execute(
                    "SELECT metadata_json FROM leases WHERE resource_key=?",
                    (key,),
                ).fetchone()
            self.assertNotIn("executor_unit", json.loads(row[0]))

    def test_runtime_refresh_executor_plan_recovery_rejects_bound_drift(self) -> None:
        owner = "runtime-refresh:test-plan-drift"
        key = "component:runtime-refresh-plan-drift"
        unit = "grabowski-task-" + "b" * 24 + "-a1.service"
        resources.acquire_resources(
            owner,
            [key],
            purpose="runtime refresh plan drift",
            ttl_seconds=1200,
            metadata={"marker": "stable"},
        )
        plan = resources.prepare_runtime_refresh_executor_lease_binding(owner, [key], unit)
        resources.bind_runtime_refresh_executor_leases(
            owner, [key], unit, prepared_binding=plan
        )
        resources.renew_resources(owner, [key], ttl_seconds=1800)

        with self.assertRaisesRegex(RuntimeError, "changed while still unit-bound"):
            resources.restore_runtime_refresh_executor_lease_binding_plan(plan)
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        self.assertEqual(unit, json.loads(row[0])["executor_unit"])

    def test_runtime_refresh_executor_plan_recovery_is_noop_before_bind(self) -> None:
        owner = "runtime-refresh:test-plan-noop"
        key = "component:runtime-refresh-plan-noop"
        unit = "grabowski-task-" + "c" * 24 + "-a1.service"
        original = resources.acquire_resources(
            owner,
            [key],
            purpose="runtime refresh plan noop",
            ttl_seconds=1200,
            metadata={"marker": "original"},
        )["leases"][0]
        plan = resources.prepare_runtime_refresh_executor_lease_binding(owner, [key], unit)

        recovery = resources.restore_runtime_refresh_executor_lease_binding_plan(plan)
        self.assertEqual("already_original", recovery["action"])
        self.assertEqual([], recovery["restored_keys"])
        self.assertEqual(original, resources.inspect_resource(key))

    def test_runtime_refresh_executor_snapshot_ignores_future_public_fields(self) -> None:
        row = {
            "resource_key": "component:runtime-refresh-snapshot",
            "owner_id": "runtime-refresh:snapshot",
            "purpose": "snapshot contract",
            "acquired_at_unix": 1,
            "updated_at_unix": 2,
            "expires_at_unix": 3,
            "metadata_sha256": "a" * 64,
            "reclaimed_from_owner": None,
            "metadata_json": "{}",
            "future_public_field": "must-not-enter-durable-plan",
        }
        snapshot = resources._runtime_refresh_executor_lease_snapshot(row)
        self.assertEqual(
            {
                "resource_key",
                "owner_id",
                "purpose",
                "acquired_at_unix",
                "updated_at_unix",
                "expires_at_unix",
                "metadata_sha256",
                "reclaimed_from_owner",
            },
            set(snapshot),
        )
        self.assertNotIn("future_public_field", snapshot)



class BureauPostMergePhysicalLeaseTests(unittest.TestCase):
    def test_worktree_admin_accepts_only_real_bureau_checkout_physical_locks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "bureau"
            repo.mkdir()
            git_dir = repo / ".git"
            git_dir.mkdir()
            root_stat = repo.stat()
            git_stat = git_dir.stat()
            admin_key = f"path:{repo / '.bureau-scopes' / 'worktree-admin'}"
            root_identity = (
                f"component:physical-checkout-root:{root_stat.st_dev}:{root_stat.st_ino}"
            )
            git_identity = (
                f"component:physical-git-common-dir:{git_stat.st_dev}:{git_stat.st_ino}"
            )
            keys = resources.normalize_resource_keys([
                root_identity, git_identity, admin_key,
                f"path:{repo}", f"path:{git_dir}",
            ])
            scope = {
                "schema_version": 1,
                "repository": str(repo),
                "task_id": "post-merge-sync-" + "a" * 16,
                "base_head": "a" * 40,
                "head": "b" * 40,
                "branch": "main",
                "worktree": str(repo),
                "effects": ["worktree-admin"],
                "paths": [str(repo)],
                "components": [],
                "runtime_resources": [],
                "processes": [],
                "deployments": [],
                "migrations": [],
                "generated_artifacts": [],
                "shared_gates": ["repository-worktree-admin"],
            }

            def assess(asked_keys: list[str], asked_scope: dict = scope) -> None:
                with sqlite3.connect(":memory:") as connection:
                    return resources._check_repository_semantic_conflicts(
                        connection,
                        keys=resources.normalize_resource_keys(asked_keys),
                        owner="operator:physical-admin-regression",
                        purpose="protected main exact fast-forward",
                        ttl_seconds=300,
                        metadata={"scope_manifest": asked_scope},
                        nonconflict_proof=None,
                        now=1,
                    )

            with (
                patch.object(resources.bureau_leases, "BUREAU_REPOSITORY_ROOT", repo),
                patch.object(resources.bureau_leases, "BUREAU_WORKTREE_ADMIN_KEY", admin_key),
            ):
                self.assertIsNone(assess(keys))

                # Exercise the real atomic lease writer against an isolated DB.
                # Only the production Bureau CLI authority is replaced by a
                # known-valid contract result; no live database is touched.
                with (
                    patch.object(resources, "RESOURCE_DB", Path(directory) / "resources.sqlite3"),
                    patch.object(
                        resources.bureau_leases,
                        "enforce_bureau_lease_contract",
                        return_value={"phase": "worktree-admin"},
                    ),
                ):
                    owner = "operator:physical-admin-regression"
                    arguments = {
                        "purpose": "protected main exact fast-forward",
                        "ttl_seconds": 300,
                        "metadata": {"scope_manifest": scope},
                        "_work_admission_mode": "convergence",
                    }
                    with self.assertRaisesRegex(ValueError, "Bureau and non-Bureau"):
                        resources.acquire_resources(
                            owner, [*keys, "component:rogue-fence"], **arguments
                        )
                    self.assertEqual([], resources.list_resources(owner_id=owner))
                    acquired = resources.acquire_resources(owner, keys, **arguments)
                    self.assertEqual(
                        keys,
                        [item["resource_key"] for item in acquired["leases"]],
                    )
                    self.assertEqual(len(keys), len(resources.list_resources(owner_id=owner)))
                    resources.release_resources(owner, keys)
                    self.assertEqual([], resources.list_resources(owner_id=owner))
                # A physical token without the real device/inode proves nothing.
                for alien in (
                    root_identity + "-foreign",
                    f"component:physical-checkout-root:{root_stat.st_dev + 1}:{root_stat.st_ino}",
                    f"component:physical-git-common-dir:{git_stat.st_dev}:{git_stat.st_ino + 1}",
                    "component:unrelated-fence",
                ):
                    with self.subTest(alien=alien):
                        replaced = [key for key in keys if key not in (root_identity, git_identity)]
                        with self.assertRaisesRegex(ValueError, "Bureau and non-Bureau"):
                            assess([*replaced, alien, git_identity])
                with self.assertRaisesRegex(ValueError, "Bureau and non-Bureau"):
                    assess([key for key in keys if key != admin_key])
                # Other Bureau paths and non-postmerge tasks must not inherit
                # the exceptional physical-lock admission.
                with self.assertRaisesRegex(ValueError, "Bureau and non-Bureau"):
                    assess([*keys, f"path:{repo / 'extra-file'}"])
                with self.assertRaisesRegex(ValueError, "Bureau and non-Bureau"):
                    assess(keys, {**scope, "task_id": "unrelated-resource-operation"})
                with self.assertRaisesRegex(ValueError, "Bureau and non-Bureau"):
                    assess(keys, {**scope, "effects": ["read"]})
                with self.assertRaisesRegex(ValueError, "requires shared gate"):
                    assess(keys, {**scope, "shared_gates": []})
                # Symlink substitution must not authenticate an old inode token.
                git_dir.rmdir()
                real_git = Path(directory) / "foreign-git"
                real_git.mkdir()
                git_dir.symlink_to(real_git, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, "Bureau and non-Bureau"):
                    assess(keys)



if __name__ == "__main__":
    unittest.main()
