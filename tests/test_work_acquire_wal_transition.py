"""Cross-layer regression for coherent SQLite WAL reader selection."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_work_acquire as work_acquire


class WorkAcquireWalTransitionTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state"

    def test_native_multibatch_survives_wal_appearance_before_open(self) -> None:
        owner = "lane:" + "e" * 32
        database = self.state / "native-wal-appearance.sqlite3"
        keys = ["component:wal-appearance-a", "component:wal-appearance-b"]
        with patch.object(work_acquire.resources, "RESOURCE_DB", database):
            acquisitions = [
                {"receipt": work_acquire.resources.acquire_resources(
                    owner, [key], purpose="WAL appearance race", ttl_seconds=3600,
                )}
                for key in keys
            ]
            wal, shm = Path(f"{database}-wal"), Path(f"{database}-shm")
            self.assertFalse(wal.exists() or shm.exists())
            store = work_acquire.resources.sqlite_store
            strict_reader = store.inventory_readonly_sqlite
            keeper = None

            @contextmanager
            def wal_appears_before_open(*args, **kwargs):
                nonlocal keeper
                keeper = sqlite3.connect(database)
                keeper.execute("SELECT count(*) FROM leases").fetchall()
                self.assertTrue(wal.is_file() and shm.is_file())
                with strict_reader(*args, **kwargs) as connection:
                    yield connection

            try:
                with patch.object(
                    store, "inventory_readonly_sqlite", side_effect=wal_appears_before_open,
                ) as selected:
                    work_acquire._verify_multibatch_live_lease_generations(
                        owner_id=owner, required_keys=keys, acquisitions=acquisitions,
                        inventory_fn=work_acquire.resources.list_resources,
                    )
                selected.assert_called_once()
            finally:
                if keeper is not None:
                    keeper.close()


if __name__ == "__main__":
    unittest.main()
