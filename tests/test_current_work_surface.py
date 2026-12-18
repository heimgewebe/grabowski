from __future__ import annotations

import sys
import shutil
import sqlite3
import tempfile
import threading
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_current_work_surface as surface
import grabowski_checkouts as checkouts_module


REPOSITORY = "/home/alex/repos/grabowski"


def task_payload() -> dict:
    return {
        "tasks": [
            {
                "task_id": "abc123",
                "state": "running",
                "attempt": 1,
                "host": "heim-pc",
                "unit": "grabowski-task-abc123.service",
                "cwd": REPOSITORY,
                "lease_owner_id": "task:abc123",
                "resource_keys": [],
                "created_at_unix": 10,
                "updated_at_unix": 20,
                "recommended_next_action": "inspect",
            }
        ],
        "pagination": {"has_more": False},
    }


class CurrentWorkSurfaceTests(unittest.TestCase):
    def test_resources_payload_uses_one_snapshot_and_one_expiry_cutoff(self) -> None:
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute(
            "CREATE TABLE leases (resource_key TEXT, expires_at_unix INTEGER)"
        )
        connection.executemany(
            "INSERT INTO leases VALUES (?, ?)",
            [("live-a", 101), ("live-b", 102), ("expired", 99)],
        )
        snapshot_opens: list[int] = []

        def snapshot():
            snapshot_opens.append(1)
            return nullcontext(connection)

        resources = SimpleNamespace(
            _resource_readonly_snapshot=snapshot,
            _now=lambda: 100,
            _public=lambda row: dict(row),
        )
        with patch.object(surface, "_module", return_value=resources):
            with patch.object(surface, "MAX_SOURCE_LEASES", 1):
                result = surface._resources_payload()
        self.assertEqual(snapshot_opens, [1])
        self.assertEqual(result["count"], 2)
        self.assertEqual([row["resource_key"] for row in result["leases"]], ["live-a"])
        self.assertTrue(result["truncated"])
        connection.close()

    def test_transient_sqlite_checkpoint_race_reobserves_only_affected_source(self) -> None:
        cases = [
            ("resources", "resource_lease", checkouts_module.resources.ResourceSchemaInventoryChanged),
            ("tasks", "durable_job", checkouts_module.tasks.TaskSchemaInventoryChanged),
            ("attention", "durable_job", checkouts_module.tasks.TaskSchemaInventoryChanged),
        ]
        for source, capability, changed in cases:
            with self.subTest(source=source):
                reads: list[int] = []
                admissions: list[str] = []
                errors: list[dict] = []

                def read():
                    reads.append(1)
                    if len(reads) == 1:
                        raise changed("sidecar rotated before SQLite snapshot")
                    return {"source": source, "complete": True}

                operator = SimpleNamespace(
                    _require_operator_capability=admissions.append,
                )
                with patch.object(surface, "_operator", return_value=operator):
                    result = surface._attempt_source(
                        source, capability, read, errors, {"complete": False},
                    )
                self.assertEqual(result, {"source": source, "complete": True})
                self.assertEqual(reads, [1, 1], "one complete fresh retry")
                self.assertEqual(admissions, [capability])
                self.assertEqual(errors, [])

    def test_attention_two_checkpoint_turnovers_reobserve_fresh_third_snapshot(self) -> None:
        attempts: list[int] = []
        admissions: list[str] = []
        errors: list[dict] = []

        def read():
            attempts.append(1)
            if len(attempts) < 3:
                raise checkouts_module.tasks.TaskSchemaInventoryChanged(
                    "Task WAL/SHM rotated before completed snapshot"
                )
            return {"records": ["valid"], "pagination": {"has_more": False}}

        with (
            patch.object(
                surface, "_operator",
                return_value=SimpleNamespace(
                    _require_operator_capability=admissions.append
                ),
            ),
            patch.object(surface.time, "sleep") as pause,
        ):
            result = surface._attempt_source(
                "attention", "durable_job", read,
                errors, {"records": [], "pagination": {"has_more": True}},
            )

        self.assertEqual(result["records"], ["valid"])
        self.assertEqual(attempts, [1, 1, 1])
        self.assertEqual(admissions, ["durable_job"])
        self.assertEqual(errors, [])
        self.assertEqual([call.args[0] for call in pause.call_args_list], [0.04, 0.08])

    def test_attention_unrelated_error_after_checkpoint_does_not_retry_again(self) -> None:
        attempts: list[int] = []
        errors: list[dict] = []

        def read():
            attempts.append(1)
            if len(attempts) == 1:
                raise checkouts_module.tasks.TaskSchemaInventoryChanged("WAL turnover")
            raise PermissionError("new untrusted condition")

        with (
            patch.object(
                surface, "_operator",
                return_value=SimpleNamespace(_require_operator_capability=lambda _: None),
            ),
            patch.object(surface.time, "sleep") as pause,
        ):
            result = surface._attempt_source(
                "attention", "durable_job", read, errors, {"partial": True},
            )

        self.assertEqual(result, {"partial": True})
        self.assertEqual(attempts, [1, 1])
        self.assertEqual(errors, [{"source": "attention", "error": "PermissionError"}])
        pause.assert_called_once_with(0.04)

    def test_persistent_sqlite_snapshot_change_stays_explicitly_partial(self) -> None:
        for source, changed in [
            ("resources", checkouts_module.resources.ResourceSchemaInventoryChanged),
            ("tasks", checkouts_module.tasks.TaskSchemaInventoryChanged),
            ("attention", checkouts_module.tasks.TaskSchemaInventoryChanged),
        ]:
            with self.subTest(source=source):
                reads: list[int] = []
                errors: list[dict] = []

                def failing_read():
                    reads.append(1)
                    raise changed("moving SQLite WAL")

                operator = SimpleNamespace(
                    _require_operator_capability=lambda _cap: None,
                )
                with patch.object(surface, "_operator", return_value=operator):
                    result = surface._attempt_source(
                        source, "durable_job", failing_read, errors, {"partial": True},
                    )
                self.assertEqual(result, {"partial": True})
                self.assertEqual(
                    reads,
                    [1, 1, 1] if source == "attention" else [1, 1],
                    "persistently changing WAL remains bounded and explicitly partial",
                )
                self.assertEqual(
                    errors, [{"source": source, "error": changed.__name__}],
                )

    def test_other_failure_and_denied_capability_do_not_retry(self) -> None:
        errors: list[dict] = []
        reads: list[int] = []

        def unexpected_failure():
            reads.append(1)
            raise RuntimeError("not a WAL snapshot race")

        operator = SimpleNamespace(_require_operator_capability=lambda _cap: None)
        with patch.object(surface, "_operator", return_value=operator):
            result = surface._attempt_source(
                "resources", "resource_lease", unexpected_failure,
                errors, {"partial": True},
            )
        self.assertEqual(result, {"partial": True})
        self.assertEqual(reads, [1])
        self.assertEqual(errors, [{"source": "resources", "error": "RuntimeError"}])

        def denied(_capability):
            raise PermissionError("capability unavailable")

        with patch.object(
            surface, "_operator",
            return_value=SimpleNamespace(_require_operator_capability=denied),
        ):
            result = surface._attempt_source(
                "tasks", "durable_job", unexpected_failure,
                errors, {"partial": True},
            )
        self.assertEqual(result, {"partial": True})
        self.assertEqual(reads, [1], "denied access cannot trigger a read")
        self.assertEqual(errors[-1], {"source": "tasks", "error": "PermissionError"})

    def test_reconciliation_uses_complete_snapshot_only_within_projection_bound(self) -> None:
        # Ordinary public reconciliation remains limited to 100 rows; the
        # internal Current Work snapshot must not arbitrarily lose row 101.
        for count, foreign_count in (
            (0, 0), (100, 0), (101, 0),
            (surface.current_work.MAX_WORKTREES, 0),
            (surface.current_work.MAX_WORKTREES + 1, 0),
            (313, 1200),
        ):
            with self.subTest(binding_count=count, foreign_count=foreign_count):
                database = {
                    "snapshot_sha256": "a" * 64,
                    "bindings": (
                        [{"checkout_key": f"row-{index}", "repo_path": REPOSITORY}
                         for index in range(count)]
                        + [{"checkout_key": f"foreign-{index}",
                            "repo_path": "/home/alex/repos/other"}
                           for index in range(foreign_count)]
                    ),
                    "retentions": [],
                }
                calls: list[dict] = []

                def reconcile(**kwargs: object) -> dict:
                    calls.append(kwargs)
                    complete = kwargs["_single_complete_snapshot"]
                    scoped = [row for row in database["bindings"]
                              if row["repo_path"] == REPOSITORY]
                    rows = scoped if complete else scoped[:100]
                    return {
                        "bindings": rows,
                        "total_count": count,
                        "pagination": {"has_more": len(rows) < count},
                    }

                reconciler = SimpleNamespace(
                    MAX_PAGE_LIMIT=100,
                    collect_lifecycle_bindings_from_db=lambda **_kwargs: database,
                    reconcile_checkout_bindings=reconcile,
                )
                with (
                    patch.object(surface, "_module", return_value=reconciler),
                    patch.object(surface, "_task_checkout_presence",
                                 return_value=({}, True)),
                ):
                    result = surface._reconciliation_payload([REPOSITORY])

                within_bound = count <= surface.current_work.MAX_WORKTREES
                self.assertEqual(calls[0]["_single_complete_snapshot"], within_bound)
                self.assertIs(calls[0]["_database_snapshot"], database)
                self.assertEqual(calls[0]["limit"], 100)
                self.assertEqual(len(result["bindings"]),
                                 count if within_bound else 100)
                self.assertEqual(result["pagination"]["has_more"], not within_bound)

    def test_reconciliation_payload_adds_complete_task_checkout_presence(self) -> None:
        database = {
            "snapshot_sha256": "a" * 64,
            "bindings": [
                {
                    "checkout_key": "checkout-bound",
                    "repo_path": REPOSITORY,
                    "owner_id": "task:bound-task",
                },
                {
                    "checkout_key": "checkout-other-owner",
                    "repo_path": REPOSITORY,
                    "owner_id": "lane:example",
                },
            ],
            "retentions": [
                {
                    "checkout_key": "checkout-retained",
                    "repo_path": REPOSITORY,
                    "owner_id": "task:retained-task",
                }
            ],
        }
        database_reads = 0
        reconciliation_snapshots: list[object] = []

        def collect_database(*, _wal_mutation_admission=None) -> dict:
            nonlocal database_reads
            self.assertTrue(callable(_wal_mutation_admission))
            database_reads += 1
            return database

        def reconcile(**kwargs: object) -> dict:
            reconciliation_snapshots.append(kwargs.get("_database_snapshot"))
            return {
                "bindings": [],
                "pagination": {"has_more": True},
                "total_count": 101,
                "source_snapshot": {
                    "database_snapshot_sha256": "a" * 64,
                },
            }

        reconciler = SimpleNamespace(
            MAX_PAGE_LIMIT=100,
            _validated_database_snapshot=lambda snapshot: snapshot,
            reconcile_checkout_bindings=reconcile,
            collect_git_worktrees_for_repos=lambda *_args, **_kwargs: {
                "worktrees": [
                    {"checkout_key": "checkout-bound"},
                    {"checkout_key": "checkout-retained"},
                    {"checkout_key": "checkout-other-owner"},
                ],
                "observable_repo_paths": [REPOSITORY],
                "errors": [],
                "errors_truncated": False,
            },
            collect_lifecycle_bindings_from_db=collect_database,
        )

        with patch.object(surface, "_module", return_value=reconciler):
            result = surface._reconciliation_payload([REPOSITORY])

        self.assertEqual(2, database_reads)
        self.assertEqual([database], reconciliation_snapshots)
        self.assertTrue(result["task_checkout_presence_complete"])
        self.assertEqual(
            result["task_checkout_presence"],
            {
                "bound-task": ["checkout-bound"],
                "retained-task": ["checkout-retained"],
            },
        )

    def test_task_checkout_presence_revalidates_injected_database_snapshot(
        self,
    ) -> None:
        database = {
            "snapshot_sha256": "a" * 64,
            "bindings": [],
            "retentions": [],
        }
        validation_calls: list[object] = []

        def validate(snapshot: object) -> dict:
            validation_calls.append(snapshot)
            raise RuntimeError("tampered injected snapshot")

        reconciler = SimpleNamespace(
            _validated_database_snapshot=validate,
            collect_lifecycle_bindings_from_db=lambda: (
                (_ for _ in ()).throw(
                    AssertionError(
                        "database read must not precede snapshot validation"
                    )
                )
            ),
            collect_git_worktrees_for_repos=lambda *_args, **_kwargs: (
                (_ for _ in ()).throw(
                    AssertionError(
                        "Git observation must not precede snapshot validation"
                    )
                )
            ),
        )

        with self.assertRaisesRegex(RuntimeError, "tampered injected snapshot"):
            surface._task_checkout_presence(
                [REPOSITORY],
                reconciler=reconciler,
                reconciliation_payload={
                    "source_snapshot": {
                        "database_snapshot_sha256": "a" * 64,
                    }
                },
                database_snapshot=database,
            )

        self.assertEqual(validation_calls, [database])

    def test_task_checkout_presence_observes_task_owned_repository_outside_scope(
        self,
    ) -> None:
        other_repository = "/home/alex/repos/other"
        observed_targets: list[list[str]] = []
        database = {
            "snapshot_sha256": "b" * 64,
            "bindings": [
                {
                    "checkout_key": "checkout-other",
                    "repo_path": other_repository,
                    "owner_id": "task:other-task",
                }
            ],
            "retentions": [],
        }
        reconciler = SimpleNamespace(
            collect_lifecycle_bindings_from_db=lambda **_kwargs: database,
            collect_git_worktrees_for_repos=lambda targets, **_kwargs: (
                observed_targets.append(list(targets))
                or {
                    "worktrees": [{"checkout_key": "checkout-other"}],
                    "observable_repo_paths": [REPOSITORY, other_repository],
                    "errors": [],
                    "errors_truncated": False,
                }
            ),
        )

        presence, complete = surface._task_checkout_presence(
            [REPOSITORY],
            reconciler=reconciler,
            reconciliation_payload={
                "source_snapshot": {
                    "database_snapshot_sha256": "b" * 64,
                }
            },
        )

        self.assertTrue(complete)
        self.assertEqual(
            observed_targets,
            [[REPOSITORY, other_repository]],
        )
        self.assertEqual(presence, {"other-task": ["checkout-other"]})

    def test_task_checkout_presence_fails_closed_when_combined_scope_exceeds_bound(
        self,
    ) -> None:
        other_repository = "/home/alex/repos/other"
        database = {
            "snapshot_sha256": "d" * 64,
            "bindings": [
                {
                    "checkout_key": "checkout-other",
                    "repo_path": other_repository,
                    "owner_id": "task:other-task",
                }
            ],
            "retentions": [],
        }
        reconciler = SimpleNamespace(
            collect_lifecycle_bindings_from_db=lambda **_kwargs: database,
            collect_git_worktrees_for_repos=lambda *_args, **_kwargs: (
                (_ for _ in ()).throw(
                    AssertionError("Git observation must not exceed repository bound")
                )
            ),
        )

        with patch.object(surface.current_work, "MAX_REPOSITORIES", 1):
            presence, complete = surface._task_checkout_presence(
                [REPOSITORY],
                reconciler=reconciler,
                reconciliation_payload={
                    "source_snapshot": {
                        "database_snapshot_sha256": "d" * 64,
                    }
                },
            )

        self.assertEqual(presence, {})
        self.assertFalse(complete)

    def test_task_checkout_presence_accepts_repository_subpath_observation(
        self,
    ) -> None:
        requested = REPOSITORY + "/src"
        database = {
            "snapshot_sha256": "c" * 64,
            "bindings": [
                {
                    "checkout_key": "checkout-bound",
                    "repo_path": REPOSITORY,
                    "owner_id": "task:bound-task",
                }
            ],
            "retentions": [],
        }
        reconciler = SimpleNamespace(
            collect_lifecycle_bindings_from_db=lambda **_kwargs: database,
            collect_git_worktrees_for_repos=lambda _targets, **_kwargs: {
                "worktrees": [{"checkout_key": "checkout-bound"}],
                "observable_repo_paths": [requested, REPOSITORY],
                "errors": [],
                "errors_truncated": False,
            },
        )

        presence, complete = surface._task_checkout_presence(
            [requested],
            reconciler=reconciler,
            reconciliation_payload={
                "source_snapshot": {
                    "database_snapshot_sha256": "c" * 64,
                }
            },
        )

        self.assertTrue(complete)
        self.assertEqual(presence, {"bound-task": ["checkout-bound"]})

    def test_attention_payload_uses_bounded_projection_only_for_current_work(
        self,
    ) -> None:
        calls: list[tuple[dict, dict]] = []

        def reconcile(parameters: dict, **kwargs: object) -> dict:
            calls.append((parameters, kwargs))
            return {"records": [], "pagination": {"has_more": False}}

        fake_attention = SimpleNamespace(
            MAX_PAGE_LIMIT=100,
            reconcile_attention=reconcile,
        )
        with patch.object(surface, "_module", return_value=fake_attention):
            surface._attention_payload("current")
            surface._attention_payload(
                "current",
                current_work_task_ids={"abc123"},
            )
            surface._attention_payload("history")

        self.assertEqual(
            (
                {"limit": 100, "view": "current"},
                {"_bounded_current_projection": True},
            ),
            calls[0],
        )
        self.assertEqual(
            (
                {"limit": 100, "view": "current"},
                {
                    "_bounded_current_projection": True,
                    "_current_work_task_ids": {"abc123"},
                },
            ),
            calls[1],
        )
        self.assertEqual(
            ({"limit": 100, "view": "history"}, {}),
            calls[2],
        )

    def test_current_work_attention_task_ids_require_complete_binding_sources(
        self,
    ) -> None:
        tasks_payload = task_payload()
        resources_payload = {
            "leases": [
                {
                    "owner_id": "task:lease-task",
                    "resource_key": "path:/tmp/lease-task",
                }
            ],
            "count": 1,
            "truncated": False,
        }
        reconciliation_payload = {
            "task_checkout_presence": {
                "checkout-task": ["checkout-key"],
            },
            "task_checkout_presence_complete": True,
        }

        task_ids = surface._current_work_attention_task_ids(
            tasks_payload,
            resources_payload,
            reconciliation_payload,
            lease_task_ids=["lease-task"],
            lease_task_ids_truncated=False,
        )

        self.assertEqual(
            task_ids,
            {"abc123", "lease-task", "checkout-task"},
        )
        self.assertIsNone(
            surface._current_work_attention_task_ids(
                tasks_payload,
                {**resources_payload, "truncated": True},
                reconciliation_payload,
                lease_task_ids=["lease-task"],
                lease_task_ids_truncated=False,
            )
        )
        self.assertIsNone(
            surface._current_work_attention_task_ids(
                tasks_payload,
                resources_payload,
                {
                    "task_checkout_presence": {},
                    "task_checkout_presence_complete": False,
                },
                lease_task_ids=["lease-task"],
                lease_task_ids_truncated=False,
            )
        )

    def test_current_work_caps_parallel_source_workers(self) -> None:
        real_executor = surface.ThreadPoolExecutor
        observed_max_workers: list[int] = []

        def executor_factory(*args: object, **kwargs: object):
            observed_max_workers.append(int(kwargs["max_workers"]))
            return real_executor(*args, **kwargs)

        operator = SimpleNamespace(
            _require_operator_capability=lambda capability: None
        )
        with patch.object(
            surface,
            "ThreadPoolExecutor",
            side_effect=executor_factory,
        ), patch.object(
            surface, "_operator", return_value=operator
        ), patch.object(
            surface, "_task_payload", return_value=task_payload()
        ), patch.object(
            surface,
            "_attention_payload",
            return_value={"records": [], "pagination": {"has_more": False}},
        ), patch.object(
            surface,
            "_resources_payload",
            return_value={"leases": [], "count": 0, "truncated": False},
        ), patch.object(
            surface,
            "_checkout_payloads",
            return_value=[{"repository": REPOSITORY, "worktrees": []}],
        ), patch.object(
            surface,
            "_reconciliation_payload",
            return_value={
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            },
        ), patch.object(
            surface, "_tmux_payload", return_value={"returncode": 0, "stdout": ""}
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface,
            "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            surface.grabowski_current_work([REPOSITORY])

        self.assertEqual(
            [surface.CURRENT_WORK_MAX_PARALLEL_SOURCES],
            observed_max_workers,
        )

    def test_surface_collects_sources_without_creating_a_second_truth(self) -> None:
        operator = SimpleNamespace(_require_operator_capability=lambda capability: None)
        with patch.object(surface, "_operator", return_value=operator), patch.object(
            surface, "_task_payload", return_value=task_payload()
        ), patch.object(
            surface,
            "_attention_payload",
            return_value={"records": [], "pagination": {"has_more": False}},
        ), patch.object(
            surface,
            "_resources_payload",
            return_value={"leases": [], "count": 0, "truncated": False},
        ), patch.object(
            surface,
            "_checkout_payloads",
            return_value=[{"repository": REPOSITORY, "worktrees": []}],
        ), patch.object(
            surface,
            "_reconciliation_payload",
            return_value={
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            },
        ), patch.object(
            surface, "_tmux_payload", return_value={"returncode": 0, "stdout": ""}
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface,
            "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            with patch.object(surface.time, "time", return_value=100):
                result = surface.grabowski_current_work([REPOSITORY])
                compact = surface.grabowski_current_work([REPOSITORY], view="compact")

        self.assertEqual(compact["view"], "compact")
        for key in ("snapshot_sha256", "selection", "pagination", "scope_contract",
                    "state_counts", "source_errors", "source_truncation", "warnings"):
            self.assertEqual(compact[key], result[key], key)
        self.assertEqual(compact["work"][0]["work_id"], result["work"][0]["work_id"])
        self.assertEqual(compact["work"][0]["action_reasons"], result["work"][0]["action_reasons"])
        self.assertIn("authority_refs", result["work"][0])
        self.assertNotIn("authority_refs", compact["work"][0])
        self.assertNotIn("heuristic_refs", compact["work"][0])
        self.assertEqual(compact["detail_projection"]["evidence_view"], "current")
        self.assertLess(len(str(compact)), len(str(result)))

        self.assertEqual(result["view"], "current")
        self.assertEqual(result["total_projected"], 1)
        self.assertEqual(result["work"][0]["work_id"], "task:abc123")
        self.assertEqual(
            result["scope_contract"]["kind"],
            "mixed_global_and_repository_filtered",
        )
        self.assertFalse(result["scope_contract"]["repository_scoped_aggregates"])
        self.assertIn(
            "a new independently mutable lifecycle or work-state truth",
            result["does_not_establish"],
        )

    def test_scope_source_enumeration_matches_actual_collectors(self) -> None:
        seen_sources: list[str] = []

        def collect(
            source: str,
            _capability: str,
            loader: object,
            _errors: list[dict],
            _default: object,
            _admitted: list[str],
        ) -> object:
            seen_sources.append(source)
            return loader()

        operator = SimpleNamespace(_require_operator_capability=lambda capability: None)
        with patch.object(surface, "_operator", return_value=operator), patch.object(
            surface, "_attempt_source", side_effect=collect
        ), patch.object(
            surface, "_task_payload", return_value=task_payload()
        ), patch.object(
            surface,
            "_attention_payload",
            return_value={"records": [], "pagination": {"has_more": False}},
        ), patch.object(
            surface,
            "_resources_payload",
            return_value={"leases": [], "count": 0, "truncated": False},
        ), patch.object(
            surface,
            "_checkout_payloads",
            return_value=[{"repository": REPOSITORY, "worktrees": []}],
        ), patch.object(
            surface,
            "_reconciliation_payload",
            return_value={
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            },
        ), patch.object(
            surface, "_tmux_payload", return_value={"returncode": 0, "stdout": ""}
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface,
            "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            result = surface.grabowski_current_work([REPOSITORY])

        declared = set(result["scope_contract"]["global_sources"]) | set(
            result["scope_contract"]["repository_filtered_sources"]
        )
        self.assertEqual(set(seen_sources), declared)
        self.assertEqual(len(seen_sources), len(declared))

    def test_independent_sources_overlap_without_dropping_evidence(self) -> None:
        operator = SimpleNamespace(_require_operator_capability=lambda capability: None)
        rendezvous = threading.Barrier(2)

        def overlap(value: object) -> object:
            rendezvous.wait(timeout=2)
            return value

        with patch.object(surface, "_operator", return_value=operator), patch.object(
            surface, "_task_payload", return_value=task_payload()
        ), patch.object(
            surface,
            "_attention_payload",
            return_value={"records": [], "pagination": {"has_more": False}},
        ), patch.object(
            surface,
            "_resources_payload",
            return_value={"leases": [], "count": 0, "truncated": False},
        ), patch.object(
            surface,
            "_checkout_payloads",
            side_effect=lambda _repositories, _errors: overlap(
                [{"repository": REPOSITORY, "worktrees": []}]
            ),
        ), patch.object(
            surface,
            "_reconciliation_payload",
            return_value={
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            },
        ), patch.object(
            surface,
            "_tmux_payload",
            side_effect=lambda: overlap({"returncode": 0, "stdout": ""}),
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface,
            "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            result = surface.grabowski_current_work([REPOSITORY])

        overlapping_errors = [
            item
            for item in result["source_errors"]
            if item["source"] in {"checkouts", "tmux"}
        ]
        self.assertEqual(overlapping_errors, [])

    def test_attention_reads_after_task_generation_advances(self) -> None:
        operator = SimpleNamespace(_require_operator_capability=lambda capability: None)
        generation = {"value": 1}
        attention_generations: list[int] = []

        def load_tasks(
            _view: str,
            _task_ids: list[str],
            *,
            required_ids_truncated: bool = False,
        ) -> dict:
            self.assertFalse(required_ids_truncated)
            generation["value"] = 2
            payload = task_payload()
            payload["tasks"][0]["attempt"] = 2
            return payload

        def load_attention(_view: str) -> dict:
            attention_generations.append(generation["value"])
            return {"records": [], "pagination": {"has_more": False}}

        with patch.object(surface, "_operator", return_value=operator), patch.object(
            surface, "_task_payload", side_effect=load_tasks
        ), patch.object(
            surface, "_attention_payload", side_effect=load_attention
        ), patch.object(
            surface,
            "_resources_payload",
            return_value={"leases": [], "count": 0, "truncated": False},
        ), patch.object(
            surface,
            "_checkout_payloads",
            return_value=[{"repository": REPOSITORY, "worktrees": []}],
        ), patch.object(
            surface,
            "_reconciliation_payload",
            return_value={
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            },
        ), patch.object(
            surface, "_tmux_payload", return_value={"returncode": 0, "stdout": ""}
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface,
            "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            result = surface.grabowski_current_work([REPOSITORY])

        self.assertEqual(attention_generations, [2])
        self.assertEqual(result["work"][0]["work_id"], "task:abc123")
        self.assertFalse(
            any(item["source"] == "attention" for item in result["source_errors"])
        )

    def test_checkout_reconciliation_waits_for_checkout_inventory(self) -> None:
        operator = SimpleNamespace(_require_operator_capability=lambda capability: None)
        checkout_finished = threading.Event()
        reconciliation_started = threading.Event()

        def load_checkouts(
            _repositories: list[str],
            _errors: list[dict],
        ) -> list[dict]:
            self.assertFalse(reconciliation_started.is_set())
            checkout_finished.set()
            return [{"repository": REPOSITORY, "worktrees": []}]

        def load_reconciliation(_repositories: list[str]) -> dict:
            self.assertTrue(checkout_finished.is_set())
            reconciliation_started.set()
            return {
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            }

        with patch.object(surface, "_operator", return_value=operator), patch.object(
            surface, "_task_payload", return_value=task_payload()
        ), patch.object(
            surface,
            "_attention_payload",
            return_value={"records": [], "pagination": {"has_more": False}},
        ), patch.object(
            surface,
            "_resources_payload",
            return_value={"leases": [], "count": 0, "truncated": False},
        ), patch.object(
            surface, "_checkout_payloads", side_effect=load_checkouts
        ), patch.object(
            surface, "_reconciliation_payload", side_effect=load_reconciliation
        ), patch.object(
            surface, "_tmux_payload", return_value={"returncode": 0, "stdout": ""}
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface,
            "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            surface.grabowski_current_work([REPOSITORY])

        self.assertTrue(checkout_finished.is_set())
        self.assertTrue(reconciliation_started.is_set())

    @patch.object(surface, "_principal", new=lambda: "cursor-test-connector")
    def test_source_capability_failure_is_visible_as_partial_evidence(self) -> None:
        def gate(capability: str) -> None:
            if capability == "tmux_interaction":
                raise PermissionError("denied")

        tasks = task_payload()
        tasks["tasks"].append(dict(tasks["tasks"][0], task_id="other"))
        operator = SimpleNamespace(_require_operator_capability=gate)
        with patch.object(surface, "_operator", return_value=operator), patch.object(
            surface, "_task_payload", return_value=tasks
        ), patch.object(
            surface,
            "_attention_payload",
            return_value={"records": [], "pagination": {"has_more": False}},
        ), patch.object(
            surface,
            "_resources_payload",
            return_value={"leases": [], "count": 0, "truncated": False},
        ), patch.object(
            surface,
            "_checkout_payloads",
            return_value=[{"repository": REPOSITORY, "worktrees": []}],
        ), patch.object(
            surface,
            "_reconciliation_payload",
            return_value={
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            },
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface,
            "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            result = surface.grabowski_current_work([REPOSITORY], limit=1)
            cursor = result["pagination"]["next_cursor"]
            follow = surface.grabowski_current_work([REPOSITORY], cursor=cursor)
            self.assertEqual(follow["source_errors"], result["source_errors"])
            self.assertNotEqual(follow["work"][0]["work_id"], result["work"][0]["work_id"])
            operator._require_operator_capability = lambda cap: gate(
                "tmux_interaction" if cap == "durable_job" else cap
            )
            with self.assertRaises(PermissionError):
                surface.grabowski_current_work([REPOSITORY], cursor=cursor)

        self.assertTrue(any(item["source"] == "tmux" for item in result["source_errors"]))
        self.assertIn("one or more source surfaces returned errors or malformed records", result["warnings"])
        self.assertEqual(result["work"][0]["observation"]["completeness"], "complete")


    def test_task_lease_ids_are_bounded_and_deterministic(self) -> None:
        payload = {
            "leases": [
                {"owner_id": "task:z-task"},
                {"owner_id": "operator:other"},
                {"owner_id": "task:a-task"},
                {"owner_id": "task:z-task"},
            ]
        }
        task_ids, truncated = surface._task_lease_ids(payload)
        self.assertEqual(task_ids, ["a-task", "z-task"])
        self.assertFalse(truncated)

    def test_surface_requests_exact_lifecycle_for_task_owned_lease(self) -> None:
        operator = SimpleNamespace(_require_operator_capability=lambda capability: None)
        seen: dict[str, object] = {}

        def load_tasks(view: str, task_ids: list[str], *, required_ids_truncated: bool = False) -> dict:
            seen["view"] = view
            seen["task_ids"] = task_ids
            seen["required_ids_truncated"] = required_ids_truncated
            return task_payload()

        with patch.object(surface, "_operator", return_value=operator), patch.object(
            surface, "_resources_payload",
            return_value={
                "leases": [{"owner_id": "task:terminal123", "resource_key": "path:/tmp/x"}],
                "count": 1,
                "truncated": False,
            },
        ), patch.object(surface, "_task_payload", side_effect=load_tasks), patch.object(
            surface, "_attention_payload",
            return_value={"records": [], "pagination": {"has_more": False}},
        ), patch.object(
            surface, "_checkout_payloads",
            return_value=[{"repository": REPOSITORY, "worktrees": []}],
        ), patch.object(
            surface,
            "_reconciliation_payload",
            return_value={
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            },
        ), patch.object(
            surface, "_tmux_payload", return_value={"returncode": 0, "stdout": ""}
        ), patch.object(
            surface, "_process_payload", return_value={"returncode": 0, "lines": []}
        ), patch.object(
            surface, "_worker_payload",
            side_effect=lambda kind, view: {"workers": [], "has_more": False},
        ):
            surface.grabowski_current_work([REPOSITORY])

        self.assertEqual(seen["view"], "current")
        self.assertEqual(seen["task_ids"], ["terminal123"])
        self.assertFalse(seen["required_ids_truncated"])

    def test_repository_scope_is_bounded_absolute_and_canonical(self) -> None:
        with self.assertRaisesRegex(ValueError, "between 1 and"):
            surface.grabowski_current_work([])
        with self.assertRaisesRegex(ValueError, "must be absolute"):
            surface.grabowski_current_work(["grabowski"])
        self.assertEqual(
            surface._require_repositories(["/home/alex/repos/../repos/grabowski"]),
            [REPOSITORY],
        )
        self.assertEqual(
            surface._require_repositories(["//home/alex/repos/grabowski"]),
            [REPOSITORY],
        )
        with self.assertRaisesRegex(ValueError, "unique canonical paths"):
            surface.grabowski_current_work(
                [REPOSITORY, "/home/alex/repos/../repos/grabowski"]
            )

    def _freeze(self, count=3):
        tasks = [dict(task_payload()["tasks"][0], task_id=f"t{n}") for n in range(count)]
        return surface.current_work.build_current_work_projection(
            tasks_payload={"tasks": tasks, "pagination": {"has_more": False}},
            attention_payload={"records": [], "pagination": {"has_more": True}},
            resources_payload={"leases": [], "truncated": False},
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [], "truncated": True}],
            repository_filters=[REPOSITORY], tmux_payload={"returncode": 0, "stdout": ""},
            process_payload={"returncode": 0, "lines": []},
            browser_payload={"workers": [], "has_more": False},
            gui_payload={"workers": [], "has_more": False},
            generated_at_unix=123, freeze=True,
        )

    @patch.object(surface, "_principal", new=lambda: "cursor-test-connector")
    def test_pinned_cursor_replays_without_any_new_observation(self):
        frozen = self._freeze()
        expected = [item["work_id"] for item in frozen["work"]]
        first = surface._pinned_page(frozen, 1, None, admitted=("durable_job",))
        cursor = first["pagination"]["next_cursor"]
        self.assertTrue(cursor.startswith("cw2."))
        frozen["work"].clear()
        with patch.object(surface, "_operator"), patch.object(
            surface, "ThreadPoolExecutor", side_effect=AssertionError("unexpected live read")
        ):
            second = surface.grabowski_current_work([REPOSITORY], limit=2, cursor=cursor)
            again = surface.grabowski_current_work([REPOSITORY], limit=2, cursor=cursor)
            self.assertEqual(second, again)
            for args in [([REPOSITORY], "history"), (["/somewhere-else"], "current")]:
                with self.assertRaisesRegex(ValueError, "scope"):
                    surface.grabowski_current_work(*args, cursor=cursor)
            for limit in [True, 0, 51]:
                with self.assertRaises(ValueError):
                    surface.grabowski_current_work([REPOSITORY], limit=limit, cursor=cursor)
        self.assertEqual([x["work_id"] for x in first["work"] + second["work"]], expected)
        self.assertFalse(second["pagination"]["has_more"])
        self.assertTrue(second["pagination"]["snapshot_replay"])
        self.assertEqual(second["generated_at_unix"], 123)
        self.assertEqual(second["source_truncation"], first["source_truncation"])
        self.assertTrue(second["source_truncation"]["checkouts"])
        self.assertEqual(second["snapshot_sha256"], first["snapshot_sha256"])

    @patch.object(surface, "_principal", new=lambda: "cursor-test-connector")
    def test_pinned_cursor_revocation_expiration_and_capacity(self):
        with patch.object(surface, "_SNAPSHOTS", {}), patch.object(surface, "_operator") as op:
            snap = self._freeze()
            first = surface._pinned_page(snap, 1, None, admitted=("durable_job",))
            cursor = first["pagination"]["next_cursor"]
            with patch.object(surface, "_principal", return_value="other"):
                with self.assertRaisesRegex(ValueError, "unavailable"):
                    surface.grabowski_current_work([REPOSITORY], cursor=cursor)
            op.return_value._require_operator_capability.side_effect = PermissionError("revoked")
            with self.assertRaises(PermissionError):
                surface.grabowski_current_work([REPOSITORY], cursor=cursor)
            for _ in range(8):
                last = surface._pinned_page(snap, 1, None, admitted=("durable_job",))
            self.assertEqual(len(surface._SNAPSHOTS), 8)
            with self.assertRaisesRegex(ValueError, "unavailable"):
                surface.grabowski_current_work([REPOSITORY], cursor=cursor)
            with patch.object(surface.time, "monotonic", return_value=float("inf")):
                with self.assertRaisesRegex(ValueError, "expired"):
                    surface.grabowski_current_work(
                        [REPOSITORY], cursor=last["pagination"]["next_cursor"]
                    )
            self.assertFalse(surface._SNAPSHOTS)
            with patch.object(surface, "_SNAPSHOT_BYTES", 1):
                fallback = surface._pinned_page(snap, 1, None, admitted=("durable_job",))
            self.assertTrue(fallback["pagination"]["next_cursor"].startswith("cw1."))
            self.assertFalse(surface._SNAPSHOTS)

    def test_multi_repository_observation_shares_the_projection_bound(self) -> None:
        def inventory(repository, **kwargs):
            count = min(kwargs["max_worktrees"], 2 if repository == "small" else 1200)
            return {"repository": repository, "worktrees": [{}] * count,
                    "truncated": repository != "small", "omitted_worktree_count": max(0, 1200 - count)}
        checkouts = SimpleNamespace(checkout_inventory=inventory,
                                    _strict_inventory_readonly_scope=nullcontext)
        errors = []
        with patch.object(surface, "_module", return_value=checkouts):
            data = surface._checkout_payloads(["large", "small", "large2"], errors)
        self.assertEqual([len(row["worktrees"]) for row in data], [1000, 2, 1000])
        self.assertEqual([row["repository"] for row in errors], ["large", "large2"])
        self.assertTrue(all(row["error"] == "CheckoutObservationPartial" for row in errors))

    def test_checkout_source_uses_bounded_observation_contract(self) -> None:
        seen: dict[str, object] = {}

        def inventory(repository: str, **kwargs: object) -> dict:
            seen["repository"] = repository
            seen.update(kwargs)
            return {
                "repository": repository,
                "worktrees": [],
                "truncated": True,
                "omitted_worktree_count": 7,
                "probe_errors": [{"stage": "status"}],
            }

        errors: list[dict] = []
        checkouts = SimpleNamespace(
            checkout_inventory=inventory,
            _strict_inventory_readonly_scope=nullcontext,
        )
        with patch.object(surface, "_module", return_value=checkouts):
            payloads = surface._checkout_payloads([REPOSITORY], errors)

        self.assertEqual(payloads[0]["repository"], REPOSITORY)
        self.assertEqual(seen["repository"], REPOSITORY)
        self.assertFalse(seen["include_processes"])
        self.assertFalse(seen["include_tasks"])
        self.assertTrue(seen["include_resources"])
        self.assertEqual(
            seen["git_timeout_seconds"],
            surface.CURRENT_WORK_GIT_TIMEOUT_SECONDS,
        )
        self.assertEqual(
            seen["observation_budget_seconds"],
            surface.CURRENT_WORK_CHECKOUT_OBSERVATION_BUDGET_SECONDS,
        )
        self.assertEqual(
            seen["max_worktrees"],
            surface.CURRENT_WORK_CHECKOUT_MAX_WORKTREES,
        )
        self.assertEqual(
            errors,
            [
                {
                    "source": "checkouts",
                    "repository": REPOSITORY,
                    "error": "CheckoutObservationPartial",
                    "omitted_worktree_count": 7,
                    "probe_error_count": 1,
                }
            ],
        )

    def test_current_work_checkout_inventory_never_creates_wal_shm(self) -> None:
        # Current Work calls the internal inventory, not the public wrapper.
        # Verify the READ_ONLY boundary even when SQLite would write SHM.
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / "source.sqlite3"
            writer = sqlite3.connect(source)
            try:
                self.assertEqual(
                    writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal"
                )
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE proof(value INTEGER)")
                writer.execute("INSERT INTO proof VALUES(42)")
                writer.commit()
                source_wal = Path(str(source) + "-wal")
                self.assertGreater(source_wal.stat().st_size, 32)

                for scenario in ("wal_without_shm", "orphaned_shm"):
                    with self.subTest(scenario=scenario):
                        database = directory / (scenario + ".sqlite3")
                        shutil.copyfile(source, database)
                        if scenario == "wal_without_shm":
                            shutil.copyfile(source_wal, Path(str(database) + "-wal"))
                        else:
                            Path(str(database) + "-shm").write_bytes(
                                b"orphaned-shm-marker"
                            )
                        before = {
                            path.name: path.read_bytes()
                            for path in directory.iterdir()
                            if path.name.startswith(database.name)
                        }

                        def inventory(repository: str, **_kwargs: object) -> dict:
                            connection = checkouts_module._readonly_connection(database)
                            if connection is not None:
                                connection.close()
                            return {"repository": repository, "worktrees": []}

                        checkouts = SimpleNamespace(
                            checkout_inventory=inventory,
                            _strict_inventory_readonly_scope=(
                                checkouts_module._strict_inventory_readonly_scope
                            ),
                        )
                        errors: list[dict] = []
                        with patch.object(surface, "_module", return_value=checkouts):
                            payloads = surface._checkout_payloads([REPOSITORY], errors)
                        self.assertEqual(payloads[0]["truncated"], True)
                        self.assertEqual(errors[0]["source"], "checkouts")
                        self.assertEqual(errors[0]["error"], "RuntimeError")
                        after = {
                            path.name: path.read_bytes()
                            for path in directory.iterdir()
                            if path.name.startswith(database.name)
                        }
                        self.assertEqual(before, after)
            finally:
                writer.close()

    def test_reconciliation_source_uses_bounded_git_timeout(self) -> None:
        seen: dict[str, object] = {}

        def reconcile(**kwargs: object) -> dict:
            seen.update(kwargs)
            return {
                "bindings": [],
                "pagination": {"has_more": False},
                "total_count": 0,
            }

        reconciler = SimpleNamespace(
            MAX_PAGE_LIMIT=100,
            reconcile_checkout_bindings=reconcile,
            collect_lifecycle_bindings_from_db=lambda **_kwargs: {
                "snapshot_sha256": "a" * 64,
            },
        )
        with patch.object(
            surface, "_module", return_value=reconciler
        ), patch.object(
            surface, "_task_checkout_presence", return_value=({}, True)
        ):
            result = surface._reconciliation_payload([REPOSITORY])

        self.assertEqual(result["bindings"], [])
        self.assertEqual(seen["repository_filters"], [REPOSITORY])
        self.assertEqual(seen["limit"], 100)
        self.assertEqual(
            seen["git_timeout_seconds"],
            surface.CURRENT_WORK_GIT_TIMEOUT_SECONDS,
        )

    def test_checkout_source_failure_is_isolated_per_repository(self) -> None:
        missing = "/home/alex/repos/missing"

        def inventory(repository: str, **_kwargs: object) -> dict:
            if repository == missing:
                raise ValueError("not a repository")
            return {"repository": repository, "worktrees": [{"path": repository}]}

        errors: list[dict] = []
        checkouts = SimpleNamespace(
            checkout_inventory=inventory,
            _strict_inventory_readonly_scope=nullcontext,
        )
        with patch.object(surface, "_module", return_value=checkouts):
            payloads = surface._checkout_payloads([REPOSITORY, missing], errors)

        self.assertEqual(payloads[0]["repository"], REPOSITORY)
        self.assertEqual(payloads[1], {"repository": missing, "worktrees": [], "truncated": True})
        self.assertEqual(
            errors,
            [{"source": "checkouts", "error": "ValueError", "repository": missing}],
        )


if __name__ == "__main__":
    unittest.main()
