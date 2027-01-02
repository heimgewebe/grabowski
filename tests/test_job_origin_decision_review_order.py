from pathlib import Path
import errno
import hashlib
import json
import multiprocessing
import os
import tempfile
import unittest
from unittest import mock

import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import grabowski_job_origin as job_origin


REPO = "heimgewebe/grabowski"
PR = 1218
HEAD = "a" * 40
BASE = "b" * 40
DIFF = "c" * 64


def binding() -> dict:
    return {
        "schema_version": 1,
        "kind": job_origin.DECISION_REVIEW_BINDING_KIND,
        "repo": REPO,
        "pr": PR,
        "head_sha": HEAD,
        "base_sha": BASE,
        "diff_sha256": DIFF,
        "slot": "independent-reviewer",
    }


def scope(observed_ns: int | None) -> dict:
    value = {
        "cwd": "/tmp/review",
        "argv_sha256": "d" * 64,
        "runtime_seconds": 60,
        "decision_bound_review": binding(),
    }
    if observed_ns is not None:
        value["started_at_unix_ns"] = observed_ns
    return value


def build(suffix: str, observed_ns: int | None) -> tuple[dict, str]:
    created_at_unix = 1_787_000_000
    if observed_ns is not None:
        created_at_unix = observed_ns // 1_000_000_000
    return job_origin.build_origin(
        unit=f"grabowski-job-{suffix}",
        owner=f"uid:{os.getuid()}",
        argv_sha256="e" * 64,
        scope=scope(observed_ns),
        notify_on_done={"requested": False, "channels": []},
        created_at_unix=created_at_unix,
        started_at="2026-09-15T12:00:00Z",
        invoker_tool="grabowski_job_start",
    )


class RepoGroundReservedJobOriginTests(unittest.TestCase):
    def test_reserved_unit_must_not_allocate_decision_review_clock(self) -> None:
        unit = "grabowski-job-rgpm-" + "a" * 16 + "-01"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaisesRegex(ValueError, "canonical 12-hex"):
                job_origin.build_origin(
                    unit=unit, owner=f"uid:{os.getuid()}",
                    argv_sha256="e" * 64,
                    scope=scope(1_900_000_000_100_000_000),
                    notify_on_done={"requested": False, "channels": []},
                    created_at_unix=1_900_000_000,
                    started_at="2030-03-17T17:46:40Z",
                    invoker_tool="grabowski_job_start",
                    jobs_root=root / "jobs", order_root=root / "order",
                )
            self.assertFalse((root / "order").exists())

    def test_reserved_unit_origin_round_trip_remains_exact(self) -> None:
        unit = "grabowski-job-rgpm-" + "a" * 16 + "-01"
        origin, digest = job_origin.build_origin(
            unit=unit,
            owner=f"uid:{os.getuid()}",
            argv_sha256="e" * 64,
            scope={
                "cwd": "/tmp",
                "argv_sha256": "e" * 64,
                "runtime_seconds": 60,
            },
            notify_on_done={"requested": False, "channels": []},
            created_at_unix=100,
            started_at="1970-01-01T00:01:40Z",
            invoker_tool="grabowski_job_start",
        )
        self.assertEqual(origin["unit"], unit)
        self.assertEqual(origin["job_id"], "rgpm-" + "a" * 16 + "-01")
        self.assertEqual(
            job_origin.validate_origin(origin, digest, expected_unit=unit),
            origin,
        )

    def test_reserved_unit_name_admits_no_other_shapes(self) -> None:
        names = (
            "grabowski-job-rgpm-" + "a" * 15 + "-01",
            "grabowski-job-rgpm-" + "a" * 17 + "-01",
            "grabowski-job-rgpm-" + "a" * 16 + "-1",
            "grabowski-job-rgpm-" + "a" * 16 + "-001",
            "grabowski-job-rgpm-" + "z" * 16 + "-01",
            "grabowski-job-rgpm-" + "a" * 16 + "-0x",
            "grabowski-job-rgpm-" + "a" * 16 + "-01-extra",
        )
        for name in names:
            with self.subTest(unit=name):
                self.assertIsNone(job_origin.UNIT_RE.fullmatch(name))
        self.assertIsNotNone(
            job_origin.UNIT_RE.fullmatch("grabowski-job-" + "f" * 12)
        )


def _first_review_worker(root, barrier, outcomes, unit):
    barrier.wait(timeout=15)
    try:
        job_origin.build_origin(
            unit=unit, owner=f"uid:{os.getuid()}", argv_sha256="e" * 64,
            scope=scope(1_900_000_000_100_000_000),
            notify_on_done={"requested": False, "channels": []},
            created_at_unix=1_900_000_000, started_at="2030-03-17T17:46:40Z",
            invoker_tool="grabowski_job_start", first_review_only=True,
            jobs_root=root / "jobs", order_root=root / "order",
        )
    except ValueError as exc:
        if "reconcile" not in str(exc):
            raise
        outcomes.put("reconcile")
    else:
        outcomes.put("admitted")


class DecisionReviewLogicalClockTests(unittest.TestCase):
    def test_conditional_review_cannot_skip_order_or_identity(self):
        guard = mock.MagicMock()
        args = dict(unit="grabowski-job-123456abcdef", owner=f"uid:{os.getuid()}",
                    argv_sha256="e" * 64, notify_on_done={"requested": False, "channels": []},
                    created_at_unix=1_787_000_000, started_at="2026-09-15T12:00:00Z",
                    invoker_tool="grabowski_job_start", first_review_only=True, registration=guard)
        valid = scope(1_787_000_000_000_000_000)
        with self.assertRaisesRegex(ValueError, "requires order allocation"):
            job_origin._build_origin(scope=valid, allocate_decision_review_order=False, **args)
        without_identity = valid.copy()
        del without_identity["decision_bound_review"]
        for invalid in (scope(None), without_identity):
            with self.assertRaisesRegex(ValueError, "requires bound ordering evidence"):
                job_origin.build_origin(scope=invalid, **args)
        guard.__enter__.assert_not_called()

    def test_personal_repository_uses_exact_canonical_registry_and_lease(self):
        import grabowski_resources as resources
        import grabowski_bureau_pickup as pickup
        import grabowski_bureau_intake as intake

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            # Deliberately use an alias different from the remote repository name.
            local = root / "repos" / "personal-alias"
            local.mkdir(parents=True)
            key = "repo:" + str(local)
            slug = "alexdermohr/future-project"
            resource = dict(id="repo.personal-alias", type="git-repository",
                            path=str(local), grabowski_key=key, github_slug=slug)
            binding = {"identity": {"registry_root": str(root / "canonical")}}
            with mock.patch.object(pickup, "_canonical_registry_binding", return_value=binding), \
                    mock.patch.object(pickup, "_registry_json", return_value=resource) as read, \
                    mock.patch.object(pickup, "_assert_registry_binding") as verify, \
                    mock.patch.object(intake, "_git_identity_lines", side_effect=lambda path, *args:
                        ["git@github.com:" + slug + ".git"] if args[0] == "remote" else [str(local)]) as git:
                self.assertEqual(resources._personal_bureau_review_key(
                    slug, {"resource_key": key}, root / "repos"), key)
                read.assert_called_once_with(root / "canonical/registry/resources/personal-alias.json",
                                             label="personal-review-resource")
                verify.assert_called_once_with(binding)
                run = "BUR-RUN-20261229T172952Z-123456789a"
                work = root / "repos" / ".bureau-worktrees" / run
                work.mkdir(parents=True)
                expected = dict(resource_key=key, owner_id="bureau-run:" + run,
                    acquired_at_unix=100, updated_at_unix=110, expires_at_unix=1200,
                    metadata_sha256="a"*64)
                with mock.patch.object(Path, "home", return_value=root):
                    self.assertEqual(resources._bureau_assignment_snapshot(expected,
                        repo=slug, workspace=work, runtime_seconds=500), expected)
                    with self.assertRaises(ValueError):
                        resources._bureau_assignment_snapshot(expected,
                            repo="other/future-project", workspace=work, runtime_seconds=500)
                for field, value in (("path", "/foreign/project"), ("github_slug", "other/future-project"),
                                     ("id", "repo.other"), ("grabowski_key", "repo:/foreign/project")):
                    with mock.patch.dict(resource, {field: value}), self.assertRaises(ValueError):
                        resources._personal_bureau_review_key(slug, {"resource_key": key}, root / "repos")
                git.side_effect = lambda path, *args: ["git@github.com:other/future-project.git"]
                with self.assertRaises(ValueError):
                    resources._personal_bureau_review_key(slug, {"resource_key": key}, root / "repos")
                with self.assertRaises(ValueError):
                    resources._personal_bureau_review_key(slug, {"resource_key": "repo:/foreign/project"},
                                                          root / "repos")

    def test_assignment_generation_must_survive_until_first_order_publication(self):
        import sqlite3
        from contextlib import closing
        import grabowski_resources as resources

        run = "BUR-RUN-20261229T172952Z-123456789a"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            work = root / "repos" / ".bureau-worktrees" / run
            work.mkdir(parents=True)
            db = root / "state" / "resources.sqlite3"
            key = "repo:" + str(root / "repos" / "grabowski")
            owner = "bureau-run:" + run
            with mock.patch.object(resources, "RESOURCE_DB", db), mock.patch.object(Path, "home", return_value=root):
                with closing(resources._database()) as conn, conn:
                    now = resources._now()
                    conn.execute(
                        "INSERT INTO leases (resource_key,owner_id,purpose,acquired_at_unix,updated_at_unix,"
                        "expires_at_unix,metadata_sha256,metadata_json) VALUES (?,?,?,?,?,?,?,?)",
                        (key, owner, "test", now-5, now-5, now+1800, "a"*64, "{}"),
                    )
                    snapshot = resources._release_lease_snapshot(conn.execute("SELECT * FROM leases").fetchone())

                def allocate(expected, seconds=900):
                    guard = resources.hold_bureau_review_lease(
                        expected, repo=REPO, workspace=work, runtime_seconds=seconds,
                    )
                    return job_origin.build_origin(
                        unit="grabowski-job-123456789abc", owner=f"uid:{os.getuid()}", argv_sha256="e"*64,
                        scope=scope(1_900_000_000_100_000_000), notify_on_done={"requested": False, "channels": []},
                        created_at_unix=1_900_000_000, started_at="2030-03-17T17:46:40Z",
                        invoker_tool="grabowski_job_start", first_review_only=True, registration=guard,
                        jobs_root=root / "jobs", order_root=root / "order",
                    )

                bureau = root / ".local/state/bureau/bureau.sqlite3"
                bureau.parent.mkdir(parents=True)
                with closing(sqlite3.connect(bureau)) as state, state:
                    state.execute("PRAGMA journal_mode=WAL")
                    state.execute("CREATE TABLE runs(run_id, workspace_path, state, error, "
                                  "external_system, external_id, external_state)")
                    state.execute("CREATE TABLE reservations(run_id)")
                    state.execute("INSERT INTO runs VALUES (?,?,'assigned',NULL,NULL,NULL,NULL)",
                                  (run, str(work)))
                    state.execute("INSERT INTO reservations VALUES (?)", (run,))

                with self.assertRaises(PermissionError):
                    allocate(snapshot, 1800)
                with self.assertRaises(ValueError):
                    allocate(dict(snapshot, owner_id="bureau-run:" + run[:-1] + "b"))
                # Same owner and expiry, different generation after Penny's last read.
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE leases SET acquired_at_unix=?, updated_at_unix=?", (now, now))
                with self.assertRaises(PermissionError):
                    allocate(snapshot)
                current = dict(snapshot, acquired_at_unix=now, updated_at_unix=now)
                keys = [f"path:{root}/candidate",
                        f"repo:{work}:operation:agent-competition:isolated"]
                (root / "candidate").mkdir()
                def reserve(expected):
                    return resources.require_bureau_competition_lease(
                        expected, repo=REPO, workspace=work, runtime_seconds=780, keys=keys,
                    )
                def acquire():
                    return resources.acquire_resources(
                        "task:" + "1"*24, list(reversed(keys)), purpose="persistent task " + "1"*24,
                        ttl_seconds=780, metadata={"task_id": "1"*24},
                    )
                with self.assertRaisesRegex(PermissionError, "lease changed") as raised:
                    with reserve(snapshot), resources.competition_lease_pair(keys) as attempt:
                        acquire()
                self.assertIs(attempt.refusal, raised.exception)
                self.assertFalse(attempt.generation_checked)
                # Simulate the durable gap after a terminal CAS and before
                # lease cleanup, including a process exit in that interval.
                with closing(sqlite3.connect(bureau)) as state, state:
                    state.execute("UPDATE runs SET state='cancelled'")
                    state.execute("DELETE FROM reservations")
                with self.assertRaises(resources.BureauLeaseChanged):
                    allocate(current)
                with self.assertRaises(resources.BureauLeaseChanged) as cancelled:
                    with reserve(current), resources.competition_lease_pair(keys) as attempt:
                        acquire()
                self.assertIs(attempt.refusal, cancelled.exception)
                self.assertFalse(attempt.generation_checked)
                with closing(sqlite3.connect(bureau)) as state, state:
                    state.execute("UPDATE runs SET state='assigned'")
                with self.assertRaises(resources.BureauLeaseChanged):
                    allocate(current)
                with closing(sqlite3.connect(bureau)) as state, state:
                    state.execute("INSERT INTO reservations VALUES (?)", (run,))
                with self.assertRaises(PermissionError) as fault:
                    with reserve(current), resources.competition_lease_pair(keys) as attempt:
                        with mock.patch.object(resources, "_check_bureau_generation",
                                               side_effect=PermissionError("read failed")):
                            acquire()
                self.assertIsNone(attempt.refusal)
                self.assertNotIsInstance(fault.exception, resources.BureauLeaseChanged)
                with self.assertRaisesRegex(PermissionError, "reservation changed"):
                    with reserve(current), resources.competition_lease_pair(keys[:1]):
                        pass
                with self.assertRaisesRegex(PermissionError, "lease not checked"):
                    with reserve(current), resources.competition_lease_pair(keys):
                        pass
                with closing(sqlite3.connect(db)) as conn:
                    self.assertEqual(conn.execute("SELECT COUNT(*) FROM leases").fetchone()[0], 1)
                with reserve(current), resources.competition_lease_pair(keys):
                    self.assertEqual(len(acquire()["leases"]), 2)
                self.assertIsNone(resources._competition_pair.get()[1])
                publish = job_origin._write_decision_review_order_state

                def race(*args, **kwargs):
                    with closing(sqlite3.connect(db, timeout=0)) as competing:
                        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                            competing.execute("DELETE FROM leases")
                    publish(*args, **kwargs)

                with mock.patch.object(job_origin, "_write_decision_review_order_state", side_effect=race) as write:
                    allocate(current)
                    write.assert_called_once()
                # Publication survives a lost response. No retry, even after release.
                with closing(sqlite3.connect(db, timeout=0)) as conn, conn:
                    self.assertEqual(conn.execute("DELETE FROM leases WHERE resource_key=?", (key,)).rowcount, 1)
                with self.assertRaisesRegex(ValueError, "reconcile"):
                    allocate(current)

    def test_two_processes_only_one_first_review_even_before_job_publication(self):
        # Both processes see an empty jobs directory. Only the existing order
        # point survives a crash between allocation and publishing the origin.
        ctx = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as temp:
            barrier, results = ctx.Barrier(2), ctx.Queue()
            workers = [
                ctx.Process(target=_first_review_worker, args=(
                    Path(temp), barrier, results, f"grabowski-job-{n:012x}",
                )) for n in (1, 2)
            ]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=25)
                self.assertEqual(worker.exitcode, 0)
            self.assertCountEqual([results.get(timeout=5) for _ in workers],
                                  ["admitted", "reconcile"])
            results.close()

    def test_first_review_follows_head_across_slots_and_clocks(self):
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                stamp = 1_900_000_000_100_000_000
                initial, _ = build("000000000001", stamp)
                state = next(job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.json"))
                before = state.read_bytes()
                other = scope(stamp)
                other["decision_bound_review"].update(slot="different", base_sha="e" * 40)
                with self.assertRaisesRegex(ValueError, "reconcile"):
                    job_origin._allocate_decision_review_order(
                        other, stamp // 10**9, first_review_only=True,
                    )
                self.assertEqual(before, state.read_bytes())
                # A separately authorized follow-up retains the normal clock.
                later, _ = build("000000000002", stamp)
                self.assertEqual(later["scope"]["started_at_unix_ns"], stamp + 1)
                other["decision_bound_review"]["head_sha"] = "f" * 40
                job_origin._allocate_decision_review_order(
                    other, stamp // 10**9, first_review_only=True,
                )
                self.assertEqual(initial["scope"]["started_at_unix_ns"], stamp)

    def test_early_first_review_check_writes_no_state_and_matches_allocation(self):
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                stamp = 1_900_000_000_100_000_000
                binding = scope(stamp)["decision_bound_review"]
                job_origin.require_first_decision_review(binding)
                self.assertEqual(list(job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.json")), [])
                build("000000000004", stamp)
                for slot in (binding["slot"], "different"):
                    with self.assertRaisesRegex(ValueError, "reconcile only"):
                        job_origin.require_first_decision_review(dict(binding, slot=slot))
                job_origin.require_first_decision_review(dict(binding, head_sha="f" * 40))
                with self.assertRaisesRegex(ValueError, "ordering"):
                    job_origin.require_first_decision_review(None)

    def test_first_review_requires_bound_ordering_and_checks_legacy_jobs(self):
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                for value in ({}, scope(None)):
                    with self.assertRaisesRegex(ValueError, "ordering"):
                        job_origin._allocate_decision_review_order(
                            value, 0, first_review_only=True,
                        )
                old, digest = build("000000000003", None)
                folder = job_origin.DECISION_REVIEW_JOBS_ROOT / old["unit"]
                folder.parent.mkdir(mode=0o700, exist_ok=True)
                folder.mkdir(mode=0o700)
                metadata = folder / "metadata.json"
                metadata.write_text(json.dumps({"origin": old, "origin_sha256": digest}))
                metadata.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "reconcile"):
                    job_origin._allocate_decision_review_order(
                        scope(1_900_000_000_000_000_000), 1_900_000_000, first_review_only=True,
                    )

    def test_historical_over_10k_job_dirs_keep_causal_frontier(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                previous, previous_hash = build("ffffffffffff", 2_000_000_000_500_000_000)
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, exist_ok=True, mode=0o700)
                folder = jobs / "grabowski-job-ffffffffffff"
                folder.mkdir(mode=0o700)
                metadata = folder / "metadata.json"
                metadata.write_text(
                    json.dumps({"origin": previous, "origin_sha256": previous_hash}),
                    encoding="utf-8",
                )
                os.chmod(metadata, 0o600)
                next(job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.json")).unlink()
                for number in range(10_010):
                    (jobs / f"grabowski-job-{number:012x}").mkdir(mode=0o700)
                current, _ = build("eeeeeeeeeeee", 1_900_000_000_100_000_000)
        self.assertEqual(current["scope"]["started_at_unix_ns"],
                         previous["scope"]["started_at_unix_ns"] + 1)

    def test_hard_typed_scan_budget_stays_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b, mock.patch.object(job_origin, "DECISION_REVIEW_ORDER_MAX_JOB_DIRECTORIES", 2):
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                for number in range(3):
                    (jobs / f"grabowski-job-{number:012x}").mkdir(mode=0o700)
                with self.assertRaisesRegex(ValueError, "directory limit"):
                    build("ffffffffffff", 1_900_000_000_100_000_000)

    def test_noncanonical_metadata_never_disappears_from_frontier(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                other = jobs / "foreign-claimed-review"
                other.mkdir(mode=0o700)
                metadata = other / "metadata.json"
                metadata.write_text("{}", encoding="utf-8")
                metadata.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "noncanonical job metadata"):
                    build("aaaaaaaaaaaa", 1_900_000_000_100_000_000)

    def test_nonmatching_names_still_consume_global_scan_budget(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b, mock.patch.object(
                job_origin, "DECISION_REVIEW_ORDER_MAX_JOB_DIRECTORIES", 2
            ):
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                for number in range(3):
                    (jobs / f"unrelated-{number}.json").write_text("{}", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "directory limit"):
                    build("aaaaaaaaaaaa", 1_900_000_000_100_000_000)

    def test_canonical_job_symlink_cannot_redirect_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                outside = Path(temp) / "outside"
                outside.mkdir(mode=0o700)
                (jobs / "grabowski-job-ffffffffffff").symlink_to(outside)
                with self.assertRaisesRegex(ValueError, "directory changed or is unsafe"):
                    build("aaaaaaaaaaaa", 1_900_000_000_100_000_000)

    def test_metadata_symlink_not_followed_even_inside_owned_job(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                job = jobs / "grabowski-job-ffffffffffff"
                job.mkdir(mode=0o700)
                target = Path(temp) / "secret.txt"
                target.write_text("secret", encoding="utf-8")
                (job / "metadata.json").symlink_to(target)
                with self.assertRaises(OSError) as failure:
                    build("aaaaaaaaaaaa", 1_900_000_000_100_000_000)
                self.assertEqual(failure.exception.errno, errno.ELOOP)

    def test_aggregate_metadata_budget_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b, mock.patch.object(
                job_origin, "DECISION_REVIEW_ORDER_MAX_TOTAL_METADATA_BYTES", 3
            ):
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                job = jobs / "grabowski-job-ffffffffffff"
                job.mkdir(mode=0o700)
                metadata = job / "metadata.json"
                metadata.write_text("{}", encoding="utf-8")
                os.chmod(metadata, 0o600)
                (job / "metadata.json").write_text('{"scope":null}', encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "aggregate budget"):
                    build("aaaaaaaaaaaa", 1_900_000_000_100_000_000)

    def test_noncanonical_symlink_cannot_hide_review_origin(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                other = Path(temp) / "other"
                other.mkdir(mode=0o700)
                (jobs / "foreign-claimed-review").symlink_to(other)
                with self.assertRaisesRegex(ValueError, "directory changed or is unsafe"):
                    build("aaaaaaaaaaaa", 1_900_000_000_100_000_000)

    def test_noncanonical_unreadable_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            a, b = self.roots(temp)
            with a, b:
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                other = jobs / "foreign-unreadable"
                other.mkdir(mode=0o700)
                other.chmod(0)
                try:
                    with self.assertRaisesRegex(
                        ValueError, "directory changed or is unsafe"
                    ):
                        build("aaaaaaaaaaaa", 1_900_000_000_100_000_000)
                finally:
                    other.chmod(0o700)

    def roots(self, temporary: str):
        root = Path(temporary)
        return (
            mock.patch.object(
                job_origin, "DECISION_REVIEW_ORDER_ROOT", root / "order"
            ),
            mock.patch.object(
                job_origin, "DECISION_REVIEW_JOBS_ROOT", root / "jobs"
            ),
        )

    def test_clock_rollback_still_produces_strict_causal_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                first_ns = 2_000_000_000_500_000_000
                second_observed_ns = 1_900_000_000_100_000_000
                first, _ = build("000000000001", first_ns)
                second, _ = build("000000000002", second_observed_ns)

        first_logical = first["scope"]["started_at_unix_ns"]
        second_logical = second["scope"]["started_at_unix_ns"]
        self.assertEqual(first_logical, first_ns)
        self.assertEqual(second_logical, first_logical + 1)
        self.assertGreater(second_logical, first_logical)
        self.assertEqual(
            second["created_at_unix"], second_logical // 1_000_000_000
        )

    def test_origin_validation_does_not_advance_logical_clock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                origin, digest = build(
                    "000000000003", 2_000_000_000_500_000_000
                )
                state_path = next(job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.json"))
                before = state_path.read_bytes()
                validated = job_origin.validate_origin(
                    origin,
                    digest,
                    expected_unit="grabowski-job-000000000003",
                )
                after = state_path.read_bytes()

        self.assertEqual(validated, origin)
        self.assertEqual(after, before)

    def test_missing_state_bootstraps_from_hash_valid_job_origin(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                first, first_digest = build(
                    "000000000004", 2_000_000_000_500_000_000
                )
                job_directory = (
                    job_origin.DECISION_REVIEW_JOBS_ROOT
                    / "grabowski-job-000000000004"
                )
                job_directory.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                job_directory.mkdir(mode=0o700)
                metadata_path = job_directory / "metadata.json"
                metadata_path.write_text(
                    json.dumps(
                        {"origin": first, "origin_sha256": first_digest},
                        sort_keys=True,
                    ),
                    encoding="utf-8",
                )
                os.chmod(metadata_path, 0o600)
                state_path = next(job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.json"))
                state_path.unlink()

                second, _ = build(
                    "000000000005", 1_900_000_000_100_000_000
                )

        self.assertEqual(
            second["scope"]["started_at_unix_ns"],
            first["scope"]["started_at_unix_ns"] + 1,
        )

    def test_interrupted_replace_preserves_last_valid_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                first, _ = build("000000000009", 2_000_000_000_500_000_000)
                state_path = next(
                    job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.json")
                )
                before = state_path.read_bytes()
                with mock.patch.object(
                    job_origin.os,
                    "replace",
                    side_effect=OSError("simulated interrupted publication"),
                ):
                    with self.assertRaisesRegex(
                        OSError, "simulated interrupted publication"
                    ):
                        build("00000000000a", 1_900_000_000_100_000_000)
                self.assertEqual(state_path.read_bytes(), before)
                self.assertEqual(
                    list(job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.tmp")), []
                )
                third, _ = build(
                    "00000000000b", 1_900_000_000_200_000_000
                )

        self.assertEqual(
            third["scope"]["started_at_unix_ns"],
            first["scope"]["started_at_unix_ns"] + 1,
        )

    def test_child_metadata_published_after_visit_invalidates_bootstrap(self) -> None:
        # Updating an already visited child leaves the JOBS ROOT timestamp
        # unchanged. An order-state rebuild must not accept that stale scan.
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                initial, digest = build("000000000004", 2_000_000_000_500_000_000)
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700)
                first = jobs / "grabowski-job-000000000004"
                second = jobs / "grabowski-job-000000000005"
                first.mkdir(mode=0o700)
                second.mkdir(mode=0o700)
                metadata = first / "metadata.json"
                metadata.write_text(
                    json.dumps({"origin": initial, "origin_sha256": digest}),
                    encoding="utf-8",
                )
                metadata.chmod(0o600)
                ordinary = second / "metadata.json"
                ordinary.write_text("{}", encoding="utf-8")
                ordinary.chmod(0o600)
                key = job_origin._decision_review_order_key(initial["scope"])
                original_open = job_origin.os.open
                visited = []
                triggered = []

                def inject(path, flags, *args, **kwargs):
                    if (
                        path in (first.name, second.name)
                        and kwargs.get("dir_fd") is not None
                    ):
                        if not visited:
                            visited.append(path)
                        elif path != visited[0] and not triggered:
                            # Mutate the child already visited, regardless of
                            # filesystem-dependent scandir iteration order.
                            prior = jobs / visited[0]
                            changed = json.loads(json.dumps(initial))
                            changed["unit"] = prior.name
                            changed["scope"]["started_at_unix_ns"] += 1000
                            changed_digest = hashlib.sha256(
                                job_origin.canonical_json_bytes(changed)
                            ).hexdigest()
                            replacement = prior / "metadata.next"
                            replacement.write_text(
                                json.dumps({
                                    "origin": changed,
                                    "origin_sha256": changed_digest,
                                }), encoding="utf-8",
                            )
                            replacement.chmod(0o600)
                            os.replace(replacement, prior / "metadata.json")
                            triggered.append(True)
                    return original_open(path, flags, *args, **kwargs)

                with mock.patch.object(job_origin.os, "open", side_effect=inject):
                    with self.assertRaisesRegex(
                        ValueError, "changed during scan"
                    ):
                        job_origin._existing_decision_review_max_ns(
                            key, jobs_root=jobs,
                        )
                self.assertEqual(triggered, [True])

    def test_inplace_metadata_rewrite_after_visit_invalidates_bootstrap(self) -> None:
        # A byte rewrite of an existing metadata inode updates file ctime,
        # but leaves the containing job directory timestamps unchanged.
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                initial, digest = build("000000000004", 2_000_000_000_500_000_000)
                jobs = job_origin.DECISION_REVIEW_JOBS_ROOT
                jobs.mkdir(parents=True, mode=0o700, exist_ok=True)
                first = jobs / "grabowski-job-000000000004"
                second = jobs / "grabowski-job-000000000005"
                for directory in (first, second):
                    directory.mkdir(mode=0o700)
                metadata = first / "metadata.json"
                metadata.write_text(
                    json.dumps({"origin": initial, "origin_sha256": digest}),
                    encoding="utf-8",
                )
                metadata.chmod(0o600)
                ordinary = second / "metadata.json"
                ordinary.write_text("{}", encoding="utf-8")
                ordinary.chmod(0o600)
                key = job_origin._decision_review_order_key(initial["scope"])
                original_open = job_origin.os.open
                visited = []
                rewritten = []

                def inject(path, flags, *args, **kwargs):
                    if path in (first.name, second.name) and kwargs.get("dir_fd") is not None:
                        if not visited:
                            visited.append(path)
                        elif path != visited[0] and not rewritten:
                            prior = jobs / visited[0]
                            old_dir = prior.stat()
                            old_inode = (prior / "metadata.json").stat().st_ino
                            changed = json.loads(json.dumps(initial))
                            changed["unit"] = prior.name
                            changed["job_id"] = prior.name.removeprefix("grabowski-job-")
                            changed["scope"]["started_at_unix_ns"] += 1000
                            changed_digest = hashlib.sha256(
                                job_origin.canonical_json_bytes(changed)
                            ).hexdigest()
                            # Retain the same pathname and inode.
                            (prior / "metadata.json").write_text(
                                json.dumps({
                                    "origin": changed,
                                    "origin_sha256": changed_digest,
                                }), encoding="utf-8",
                            )
                            self.assertEqual((prior / "metadata.json").stat().st_ino, old_inode)
                            self.assertEqual(
                                (prior.stat().st_mtime_ns, prior.stat().st_ctime_ns),
                                (old_dir.st_mtime_ns, old_dir.st_ctime_ns),
                            )
                            rewritten.append(True)
                    return original_open(path, flags, *args, **kwargs)

                with mock.patch.object(job_origin.os, "open", side_effect=inject):
                    with self.assertRaisesRegex(ValueError, "metadata changed during scan"):
                        job_origin._existing_decision_review_max_ns(key, jobs_root=jobs)
                self.assertEqual(rewritten, [True])

    def test_corrupt_order_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                build("000000000006", 2_000_000_000_500_000_000)
                state_path = next(job_origin.DECISION_REVIEW_ORDER_ROOT.glob("*.json"))
                state_path.write_text("{}", encoding="utf-8")
                with self.assertRaisesRegex(
                    ValueError, "decision review ordering state"
                ):
                    build("000000000007", 1_900_000_000_100_000_000)

    def test_legacy_scope_without_fine_ordering_evidence_stays_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            order_patch, jobs_patch = self.roots(temporary)
            with order_patch, jobs_patch:
                origin, _ = build("000000000008", None)
                state_root_exists = job_origin.DECISION_REVIEW_ORDER_ROOT.exists()

        self.assertEqual(origin["created_at_unix"], 1_787_000_000)
        self.assertNotIn("started_at_unix_ns", origin["scope"])
        self.assertFalse(state_root_exists)


if __name__ == "__main__":
    unittest.main()