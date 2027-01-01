from __future__ import annotations

from pathlib import Path
import errno
import sqlite3
import os
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

# Always exercise the candidate source, not the previously deployed Nix package.
SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_sqlite_store as sqlite_store


class InventoryChanged(RuntimeError):
    pass


class SQLiteStoreTests(unittest.TestCase):
    def test_coherent_reader_reselects_new_wal_only_before_yield_with_admission(self) -> None:
        for case in ("appears", "no_gate", "gate_denied", "incomplete", "after_yield", "quiet"):
            with self.subTest(case=case), TemporaryDirectory() as directory:
                db = Path(directory) / "transition.sqlite3"
                wal, shm = Path(f"{db}-wal"), Path(f"{db}-shm")
                writer = sqlite3.connect(db)
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES (1)")
                writer.commit()
                writer.close()
                self.assertFalse(wal.exists() or shm.exists())
                writer = None
                admissions = []
                yielded = []
                original = sqlite_store.inventory_readonly_sqlite

                def start_writer():
                    nonlocal writer
                    writer = sqlite3.connect(db)
                    writer.execute("INSERT INTO sample VALUES (2)")
                    writer.commit()
                    self.assertTrue(wal.is_file() and shm.is_file())

                def start_before_entry(*args, **kwargs):
                    if case in {"appears", "no_gate", "gate_denied"}:
                        start_writer()
                    elif case == "incomplete":
                        shm.touch()
                    return original(*args, **kwargs)

                def admit():
                    admissions.append(True)
                    if case == "gate_denied":
                        raise PermissionError("test gate refused")

                def observe():
                    with sqlite_store.inventory_coherent_readonly_sqlite(
                        db, temporary_prefix="unused-transition-",
                        error_type=InventoryChanged,
                        wal_mutation_admission=None if case == "no_gate" else admit,
                    ) as connection:
                        yielded.append([r[0] for r in connection.execute(
                            "SELECT value FROM sample ORDER BY value"
                        )])
                        if case == "after_yield":
                            start_writer()

                try:
                    with patch.object(
                        sqlite_store, "inventory_readonly_sqlite",
                        side_effect=start_before_entry,
                    ) as selected:
                        if case in {"appears", "quiet"}:
                            observe()
                        elif case == "gate_denied":
                            with self.assertRaises(PermissionError):
                                observe()
                        else:
                            with self.assertRaises(InventoryChanged):
                                observe()
                        selected.assert_called_once()
                    self.assertEqual(
                        admissions, [True] if case in {"appears", "gate_denied"} else []
                    )
                    self.assertEqual(
                        yielded,
                        [[1, 2]] if case == "appears" else
                        [[1]] if case in {"quiet", "after_yield"} else [],
                    )
                finally:
                    if writer is not None:
                        writer.close()

    def test_ungated_native_wal_public_snapshot_never_opens_sqlite(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "live.sqlite3"
            writer = sqlite3.connect(database)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES(1)")
                writer.commit()
                sidecars = [database, Path(str(database) + "-wal"),
                            Path(str(database) + "-shm")]
                self.assertTrue(all(path.is_file() for path in sidecars))
                before = {path.name: path.read_bytes() for path in sidecars}
                # mode=ro can still write a WAL SHM read mark: a public
                # observation must reject before attempting SQLite.connect.
                with patch.object(
                    sqlite_store.sqlite3, "connect",
                    side_effect=AssertionError("unadmitted WAL reader opened SQLite"),
                ) as connect:
                    with self.assertRaisesRegex(PermissionError, "mutation admission"):
                        with sqlite_store.inventory_coherent_readonly_sqlite(
                            database, temporary_prefix="unused-coherent-",
                            error_type=InventoryChanged,
                        ):
                            pass
                    connect.assert_not_called()
                self.assertEqual(before, {
                    path.name: path.read_bytes() for path in sidecars
                })
            finally:
                writer.close()

    def test_copy_regular_file_preserves_bytes_and_private_mode(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            source = root / "source.sqlite3"
            target = root / "snapshot.sqlite3"
            payload = b"sqlite-snapshot" * 4096
            source.write_bytes(payload)

            identity = sqlite_store.copy_regular_file(
                source,
                target,
                error_type=InventoryChanged,
            )

            self.assertEqual(payload, target.read_bytes())
            self.assertEqual(len(payload), identity[2])
            self.assertEqual(0o600, stat.S_IMODE(target.stat().st_mode))

    def test_copy_regular_file_stops_streaming_at_byte_budget(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            source = root / "source.sqlite3"
            payload = b"w" * 12288
            source.write_bytes(payload)
            with patch.object(sqlite_store, "COPY_CHUNK_BYTES", 4096):
                with self.assertRaises(InventoryChanged):
                    sqlite_store.copy_regular_file(
                        source,
                        root / "over.sqlite3",
                        error_type=InventoryChanged,
                        max_bytes=8192,
                    )
                # Nothing past the budget reaches the private copy.
                self.assertEqual(8192, (root / "over.sqlite3").stat().st_size)
                identity = sqlite_store.copy_regular_file(
                    source,
                    root / "exact.sqlite3",
                    error_type=InventoryChanged,
                    max_bytes=len(payload),
                )
            self.assertEqual(len(payload), identity[2])
            self.assertEqual(payload, (root / "exact.sqlite3").read_bytes())

    def test_reflink_only_never_streams_on_unsupported_filesystem(self) -> None:
        with TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            target = Path(directory) / "clone"
            source.write_bytes(b"source" * 4096)
            before = sqlite_store.file_identity(source)
            with patch.object(
                sqlite_store.fcntl, "ioctl",
                side_effect=OSError(errno.EOPNOTSUPP, "unsupported clone"),
            ) as clone, patch.object(
                sqlite_store.os, "dup",
                side_effect=AssertionError("reflink-only streamed source"),
            ):
                with self.assertRaises(sqlite_store.ReflinkUnavailable):
                    sqlite_store.copy_regular_file(
                        source, target, error_type=InventoryChanged,
                        max_bytes=1, reflink_only=True,
                    )
            clone.assert_called_once()
            self.assertEqual(0, target.stat().st_size)
            self.assertEqual(before, sqlite_store.file_identity(source))

    def test_reflink_wal_snapshot_preserves_source_and_reads_committed_row(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "store.sqlite3"
            writer = sqlite3.connect(database)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE items(value TEXT)")
                writer.execute("INSERT INTO items VALUES ('wal-only')")
                writer.commit()
                files = (database, Path(f"{database}-wal"), Path(f"{database}-shm"))
                before = [(sqlite_store.file_identity(f), f.read_bytes()) for f in files]
                try:
                    with sqlite_store.inventory_readonly_sqlite(
                        database, temporary_prefix="reflink-budget-",
                        error_type=InventoryChanged, max_copy_bytes=1,
                        reflink_only=True,
                    ) as connection:
                        self.assertEqual("wal-only", connection.execute(
                            "SELECT value FROM items"
                        ).fetchone()[0])
                except sqlite_store.ReflinkUnavailable:
                    self.skipTest("filesystem does not support CoW clone")
                self.assertEqual(before, [
                    (sqlite_store.file_identity(f), f.read_bytes()) for f in files
                ])
            finally:
                writer.close()

    def test_inventory_wal_copy_enforces_combined_byte_budget(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            database = Path(temporary_directory) / "store.sqlite3"
            writer = sqlite3.connect(database)
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE items(value TEXT)")
            writer.execute("INSERT INTO items VALUES ('wal-only')")
            writer.commit()
            try:
                wal = Path(f"{database}-wal")
                total = database.stat().st_size + wal.stat().st_size
                with self.assertRaises(InventoryChanged):
                    with sqlite_store.inventory_readonly_sqlite(
                        database,
                        temporary_prefix="budget-test-",
                        error_type=InventoryChanged,
                        max_copy_bytes=total - 1,
                    ):
                        pass
                with sqlite_store.inventory_readonly_sqlite(
                    database,
                    temporary_prefix="budget-test-",
                    error_type=InventoryChanged,
                    max_copy_bytes=total,
                ) as connection:
                    self.assertEqual(
                        [("wal-only",)],
                        [tuple(row) for row in connection.execute("SELECT value FROM items")],
                    )
            finally:
                writer.close()

    def test_copy_regular_file_rejects_truncated_target(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            source = root / "source.sqlite3"
            target = root / "snapshot.sqlite3"
            source.write_bytes(b"sqlite-snapshot" * 4096)
            original_chmod = sqlite_store.os.chmod

            def truncate_after_copy(path: str | bytes | Path, mode: int) -> None:
                original_chmod(path, mode)
                Path(path).write_bytes(b"")

            with patch.object(
                sqlite_store.os,
                "chmod",
                side_effect=truncate_after_copy,
            ):
                with self.assertRaisesRegex(
                    InventoryChanged,
                    "Store changed while schema inventory was read",
                ):
                    sqlite_store.copy_regular_file(
                        source,
                        target,
                        error_type=InventoryChanged,
                    )

    def test_strict_observer_rejects_live_wal_without_any_copy(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            database = root / "active.sqlite3"
            keeper = sqlite3.connect(database)
            try:
                self.assertEqual("wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0])
                keeper.execute("PRAGMA wal_autocheckpoint=0")
                keeper.execute("CREATE TABLE sample(value INTEGER)")
                keeper.execute("INSERT INTO sample VALUES (42)")
                keeper.commit()
                self.assertTrue(Path(str(database) + "-wal").is_file())
                before = {item.name: item.read_bytes() for item in root.iterdir()}
                with patch.object(
                    sqlite_store.tempfile, "TemporaryDirectory",
                    side_effect=AssertionError("tempfile creation is a write"),
                ) as temp_copy:
                    with self.assertRaisesRegex(InventoryChanged, "Strict read-only"):
                        with sqlite_store.inventory_readonly_sqlite(
                            database,
                            temporary_prefix="must-not-copy-",
                            error_type=InventoryChanged,
                            allow_wal_copy=False,
                        ):
                            self.fail("WAL reader must not be opened")
                temp_copy.assert_not_called()
                self.assertEqual(
                    before, {item.name: item.read_bytes() for item in root.iterdir()}
                )
            finally:
                keeper.close()

    def test_wal_mode_quiescent_strict_reader_uses_immutable_uri_without_sidecars(self) -> None:
        from contextlib import closing

        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            database = root / "wal-mode.sqlite3"
            with closing(sqlite3.connect(database)) as writer, writer:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES (42)")
            before = sorted(item.name for item in root.iterdir())
            self.assertEqual([database.name], before)
            original_connect = sqlite3.connect
            called_uris: list[str] = []

            def capture(*args, **kwargs):
                called_uris.append(str(args[0]))
                return original_connect(*args, **kwargs)

            with patch.object(sqlite_store.sqlite3, "connect", side_effect=capture):
                with sqlite_store.inventory_readonly_sqlite(
                    database,
                    temporary_prefix="must-not-copy-",
                    error_type=InventoryChanged,
                    allow_wal_copy=False,
                ) as connection:
                    self.assertEqual(
                        42, connection.execute("SELECT value FROM sample").fetchone()[0]
                    )
                    self.assertEqual(before, sorted(item.name for item in root.iterdir()))
            self.assertEqual(1, len(called_uris))
            self.assertTrue(called_uris[0].endswith("?mode=ro&immutable=1"))
            self.assertEqual(before, sorted(item.name for item in root.iterdir()))

    def test_strict_observer_reads_quiescent_database_on_readonly_media(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            database = root / "quiescent.sqlite3"
            with sqlite3.connect(database) as writer:
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES (42)")
            before = sorted(item.name for item in root.iterdir())
            os.chmod(database, 0o400)
            os.chmod(root, 0o500)
            try:
                with sqlite_store.inventory_readonly_sqlite(
                    database,
                    temporary_prefix="must-not-copy-",
                    error_type=InventoryChanged,
                    allow_wal_copy=False,
                ) as reader:
                    self.assertEqual(42, reader.execute("SELECT value FROM sample").fetchone()[0])
                self.assertEqual(before, sorted(item.name for item in root.iterdir()))
            finally:
                os.chmod(root, 0o700)


    def test_strict_observer_reads_checkpointed_empty_wal_with_existing_shm(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "checkpointed.sqlite3"
            writer = sqlite3.connect(database)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE sample(value TEXT)")
                writer.execute("INSERT INTO sample VALUES ('checkpointed')")
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                wal = Path(str(database) + "-wal")
                shm = Path(str(database) + "-shm")
                self.assertTrue(shm.is_file())
                self.assertTrue(wal.is_file())
                self.assertEqual(0, wal.stat().st_size)
                before = {item.name: item.read_bytes() for item in root.iterdir()}
                with patch.object(
                    sqlite_store.tempfile,
                    "TemporaryDirectory",
                    side_effect=AssertionError("zero-frame WAL must not be copied"),
                ) as temporary:
                    with sqlite_store.inventory_readonly_sqlite(
                        database,
                        temporary_prefix="not-allowed-to-copy-",
                        error_type=InventoryChanged,
                        allow_wal_copy=False,
                        allow_checkpointed_empty_wal=True,
                    ) as reader:
                        self.assertEqual(
                            "checkpointed",
                            reader.execute("SELECT value FROM sample").fetchone()[0],
                        )
                temporary.assert_not_called()
                self.assertEqual(
                    before, {item.name: item.read_bytes() for item in root.iterdir()},
                )
            finally:
                writer.close()

    def test_strict_observer_rejects_empty_wal_modified_during_observation(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "changed.sqlite3"
            writer = sqlite3.connect(database)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                wal = Path(str(database) + "-wal")
                self.assertEqual(0, wal.stat().st_size)
                with self.assertRaises(InventoryChanged):
                    with sqlite_store.inventory_readonly_sqlite(
                        database,
                        temporary_prefix="not-allowed-to-copy-",
                        error_type=InventoryChanged,
                        allow_wal_copy=False,
                        allow_checkpointed_empty_wal=True,
                    ) as reader:
                        reader.execute("SELECT count(*) FROM sample").fetchone()
                        wal.write_bytes(b"unsafe-new-wal-content")
            finally:
                writer.close()

    def test_strict_observer_rejects_new_wal_commit_during_immutable_read(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "racing.sqlite3"
            writer = sqlite3.connect(database)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                self.assertEqual(0, Path(str(database) + "-wal").stat().st_size)
                with self.assertRaises(InventoryChanged):
                    with sqlite_store.inventory_readonly_sqlite(
                        database,
                        temporary_prefix="not-allowed-to-copy-",
                        error_type=InventoryChanged,
                        allow_wal_copy=False,
                        allow_checkpointed_empty_wal=True,
                    ) as reader:
                        self.assertEqual(
                            0, reader.execute("SELECT count(*) FROM sample").fetchone()[0],
                        )
                        writer.execute("INSERT INTO sample VALUES (1)")
                        writer.commit()
            finally:
                writer.close()

    def test_strict_observer_rejects_symlinked_empty_wal(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "linked.sqlite3"
            with sqlite3.connect(database) as writer:
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.commit()
            target = Path(directory) / "empty-wal"
            target.write_bytes(b"")
            Path(str(database) + "-wal").symlink_to(target)
            with self.assertRaises(InventoryChanged):
                with sqlite_store.inventory_readonly_sqlite(
                    database,
                    temporary_prefix="not-allowed-to-copy-",
                    error_type=InventoryChanged,
                    allow_wal_copy=False,
                    allow_checkpointed_empty_wal=True,
                ):
                    self.fail("symlinked sidecars must never be trusted")


    def test_strict_observer_rejects_orphaned_shm_without_wal(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "orphaned.sqlite3"
            with sqlite3.connect(database) as writer:
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.commit()
            orphaned = Path(str(database) + "-shm")
            orphaned.write_bytes(b"former-shm-without-wal")
            before = orphaned.read_bytes()
            with self.assertRaisesRegex(InventoryChanged, "Strict read-only"):
                with sqlite_store.inventory_readonly_sqlite(
                    database,
                    temporary_prefix="not-allowed-to-copy-",
                    error_type=InventoryChanged,
                    allow_wal_copy=False,
                    allow_checkpointed_empty_wal=True,
                ):
                    self.fail("orphaned SHM does not prove successful WAL checkpoint")
            self.assertEqual(before, orphaned.read_bytes())

    def test_strict_observer_default_denies_zero_length_wal_and_shm(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "denied.sqlite3"
            writer = sqlite3.connect(database)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                self.assertEqual(0, Path(str(database) + "-wal").stat().st_size)
                with self.assertRaisesRegex(InventoryChanged, "Strict read-only snapshot unavailable"):
                    with sqlite_store.inventory_readonly_sqlite(
                        database,
                        temporary_prefix="no-implicit-wal0-",
                        error_type=InventoryChanged,
                        allow_wal_copy=False,
                    ):
                        self.fail("Zero-length WAL alone cannot grant global strict-read permission")
            finally:
                writer.close()

    @unittest.skipUnless(sys.platform == "linux", "Linux service launcher")
    def test_empty_wal_header_ignores_service_argv0(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "service.sqlite3"
            writer = sqlite3.connect(path)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES(42)")
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                # exec -a changes sys.executable to a service wrapper, not Python.
                launcher = str(Path(directory) / "not-a-python-launcher")
                with patch.object(sys, "executable", launcher):
                    with sqlite_store.inventory_coherent_readonly_sqlite(
                        path, temporary_prefix="unused-", error_type=InventoryChanged,
                        allow_checkpointed_empty_wal=True,
                        wal_mutation_admission=lambda: self.fail("unexpected SHM admission"),
                    ) as reader:
                        self.assertEqual(reader.execute("SELECT value FROM sample").fetchone()[0], 42)
            finally:
                writer.close()

    def test_empty_sidecars_do_not_prove_wal_mode(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "other.sqlite3"
            writer = sqlite3.connect(path)
            try:
                self.assertEqual(writer.execute("PRAGMA journal_mode=DELETE").fetchone()[0], "delete")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.commit()
            finally:
                writer.close()
            for suffix in ("-wal", "-shm"):
                Path(str(path) + suffix).touch(mode=0o600)
            exposed = []
            with self.assertRaises(InventoryChanged):
                with sqlite_store.inventory_coherent_readonly_sqlite(
                    path, temporary_prefix="unused-", error_type=InventoryChanged,
                    allow_checkpointed_empty_wal=True,
                    wal_mutation_admission=lambda: self.fail("unexpected SHM admission"),
                ):
                    exposed.append(True)
            self.assertEqual(exposed, [])

    def test_empty_wal_preserves_private_origin(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "origin.sqlite3"
            writer = sqlite3.connect(path)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

                def observe():
                    return sqlite_store.inventory_coherent_readonly_sqlite(
                        path, temporary_prefix="unused-", error_type=InventoryChanged,
                        allow_checkpointed_empty_wal=True,
                        wal_mutation_admission=lambda: self.fail("unexpected SHM admission"),
                    )

                with self.subTest(case="trusted_schema"), observe() as reader:
                    self.assertEqual(reader.execute("PRAGMA trusted_schema").fetchone()[0], 0)
                connect = sqlite3.connect

                def commit_during_open(*args, **kwargs):
                    writer.execute("INSERT INTO sample VALUES(42)")
                    writer.commit()
                    return connect(*args, **kwargs)

                exposed = []
                with self.subTest(case="changed_before_yield"), patch.object(
                    sqlite3, "connect", side_effect=commit_during_open
                ), self.assertRaises(InventoryChanged):
                    with observe():
                        exposed.append(True)
                self.assertEqual(exposed, [])
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                for target in (path.parent, path, Path(str(path) + "-wal"), Path(str(path) + "-shm")):
                    mode = stat.S_IMODE(target.stat().st_mode)
                    try:
                        with self.subTest(mode=target.name), self.assertRaises(InventoryChanged):
                            target.chmod(mode | stat.S_IWGRP)
                            with observe():
                                self.fail("writable origin exposed")
                    finally:
                        target.chmod(mode)
                with self.subTest(case="late_mode"), self.assertRaises(InventoryChanged):
                    with observe():
                        path.parent.chmod(0o770)
                path.parent.chmod(0o700)
                os.link(path, path.parent / "other")
                with self.subTest(case="link"), self.assertRaises(InventoryChanged):
                    with observe():
                        self.fail("multiply linked database exposed")
            finally:
                writer.close()

    def test_coherent_empty_wal_opt_in_and_later_frame(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "opt-in.sqlite3"
            writer = sqlite3.connect(path)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES(1)")
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                admissions = []

                def observe(opt_in=True):
                    return sqlite_store.inventory_coherent_readonly_sqlite(
                        path, temporary_prefix="unused-", error_type=InventoryChanged,
                        allow_checkpointed_empty_wal=opt_in,
                        wal_mutation_admission=lambda: admissions.append(1),
                    )

                with observe() as reader:
                    self.assertEqual(reader.execute("SELECT value FROM sample").fetchone()[0], 1)
                self.assertEqual(admissions, [])
                with observe(False):
                    pass
                self.assertEqual(admissions, [1])

                with self.assertRaises(InventoryChanged):
                    with observe() as reader:
                        reader.execute("SELECT value FROM sample").fetchall()
                        writer.execute("INSERT INTO sample VALUES(2)")
                        writer.commit()
                self.assertEqual(admissions, [1])
                with observe() as reader:
                    self.assertEqual(reader.execute("SELECT sum(value) FROM sample").fetchone()[0], 3)
                self.assertEqual(admissions, [1, 1])
            finally:
                writer.close()

    def test_coherent_reader_pins_wal_snapshot_during_concurrent_commit(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "live.sqlite3"
            writer = sqlite3.connect(path)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES(1)")
                writer.commit()
                wal = Path(str(path) + "-wal")
                shm = Path(str(path) + "-shm")
                before_names = sorted(p.name for p in Path(directory).iterdir())
                self.assertIn(wal.name, before_names)
                self.assertIn(shm.name, before_names)
                admissions = []
                with sqlite_store.inventory_coherent_readonly_sqlite(
                    path, temporary_prefix="unused-coherent-",
                    error_type=InventoryChanged,
                    wal_mutation_admission=lambda: admissions.append(True),
                ) as reader:
                    self.assertEqual(reader.execute("SELECT count(*) FROM sample").fetchone()[0], 1)
                    writer.execute("INSERT INTO sample VALUES(2)")
                    writer.commit()
                    self.assertEqual(reader.execute("SELECT count(*) FROM sample").fetchone()[0], 1)
                self.assertEqual(admissions, [True])
                self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), before_names)
                self.assertEqual(writer.execute("SELECT count(*) FROM sample").fetchone()[0], 2)
            finally:
                writer.close()

    def test_coherent_reader_tolerates_legacy_client_close_without_wal_write(self) -> None:
        # Some legacy inventory callers explicitly close the connection;
        # outer snapshot cleanup must not rollback() an already closed handle.
        with TemporaryDirectory() as directory:
            database = Path(directory) / "live.sqlite3"
            writer = sqlite3.connect(database)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES(7)")
                writer.commit()
                sources = [
                    database,
                    Path(str(database) + "-wal"),
                    Path(str(database) + "-shm"),
                ]
                self.assertTrue(all(path.is_file() for path in sources))
                # SHM is transient SQLite synchronization memory: a
                # legitimate reader may update its read mark. The database
                # and WAL bytes, sidecar existence and inode must stay intact.
                before = {str(path): path.read_bytes() for path in sources[:2]}
                names = sorted(item.name for item in Path(directory).iterdir())
                shm_inode = sources[2].stat().st_ino
                with sqlite_store.inventory_coherent_readonly_sqlite(
                    database, temporary_prefix="unused-coherent-",
                    error_type=InventoryChanged,
                    wal_mutation_admission=lambda: None,
                ) as reader:
                    self.assertEqual(
                        7, reader.execute("SELECT value FROM sample").fetchone()[0]
                    )
                    reader.close()
                self.assertEqual(
                    before, {str(path): path.read_bytes() for path in sources[:2]}
                )
                self.assertEqual(
                    names, sorted(item.name for item in Path(directory).iterdir())
                )
                self.assertEqual(shm_inode, sources[2].stat().st_ino)
            finally:
                writer.close()

    def test_coherent_reader_rejects_wal_without_shm_without_creating_it(self) -> None:
        from shutil import copyfile
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.sqlite3"
            target = root / "target.sqlite3"
            writer = sqlite3.connect(source)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE sample(value INTEGER)")
                writer.execute("INSERT INTO sample VALUES(42)")
                writer.commit()
                copyfile(source, target)
                copyfile(Path(str(source) + "-wal"), Path(str(target) + "-wal"))
                before = {p.name: p.read_bytes() for p in root.iterdir() if p.name.startswith("target")}
                with self.assertRaisesRegex(InventoryChanged, "Strict read-only snapshot unavailable"):
                    with sqlite_store.inventory_coherent_readonly_sqlite(
                        target, temporary_prefix="unused-coherent-",
                        error_type=InventoryChanged,
                    ):
                        pass
                after = {p.name: p.read_bytes() for p in root.iterdir() if p.name.startswith("target")}
                self.assertEqual(before, after)
                self.assertFalse(Path(str(target) + "-shm").exists())
            finally:
                writer.close()

if __name__ == "__main__":
    unittest.main()
