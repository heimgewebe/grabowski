import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_chronik as chronik  # noqa: E402


def record(**overrides):
    value = {
        "task_id": "a" * 24,
        "unit": "grabowski-task-" + "a" * 24 + "-a1.service",
        "attempt": 1,
        "created_at_unix": 1_700_000_000,
        "updated_at_unix": 1_700_000_100,
        "terminalized_at_unix": 1_700_000_200,
    }
    value.update(overrides)
    return value


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def write_archive_fixture(root, source_name, events):
    source_dir = root / "grabowski" / "chronik-outbox"
    bundle_dir = source_dir / "bundles"
    bundle_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    source_path = source_dir / source_name
    source_raw = b"".join(
        chronik._canonical_bytes(event) + b"\n" for event in events
    )
    source_sha256 = sha256_bytes(source_raw)
    bundle_sha256 = sha256_bytes(source_raw)
    bundle_file = f"grabowski-{bundle_sha256}.bundle.jsonl"
    (bundle_dir / bundle_file).write_bytes(source_raw)
    source_record = {
        "schema_version": chronik.BUNDLE_SOURCE_SCHEMA,
        "source_name": source_name,
        "source_path": str(source_path),
        "source_sha256": source_sha256,
        "source_bytes": len(source_raw),
        "offset": 0,
        "event_ids": [event["event_id"] for event in events],
        "terminal_kind": events[-1]["kind"],
    }
    source_record["record_sha256"] = sha256_bytes(
        chronik._canonical_bytes(source_record)
    )
    manifest = {
        "schema_version": chronik.BUNDLE_MANIFEST_SCHEMA,
        "domain": "agent.ledger",
        "created_at": "2026-07-18T00:00:00Z",
        "bundle_file": bundle_file,
        "bundle_sha256": bundle_sha256,
        "bundle_bytes": len(source_raw),
        "source_count": 1,
        "event_count": len(events),
        "sources": [source_record],
        "historical_only": True,
        "does_not_establish": ["writer_authority"],
    }
    manifest["manifest_sha256"] = sha256_bytes(
        chronik._canonical_bytes(manifest)
    )
    manifest_file = f"grabowski-{bundle_sha256}.manifest.json"
    (bundle_dir / manifest_file).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    index = {
        "schema_version": chronik.ARCHIVE_INDEX_SCHEMA,
        "domain": "agent.ledger",
        "manifest_count": 1,
        "source_count": 1,
        "manifests": [
            {"file": manifest_file, "sha256": manifest["manifest_sha256"]}
        ],
        "sources": [
            {
                "source_name": source_name,
                "source_sha256": source_sha256,
                "event_ids": [event["event_id"] for event in events],
                "manifest_index": 0,
            }
        ],
        "historical_only": True,
        "authoritative": False,
        "reconstructible": True,
        "does_not_establish": ["writer_authority"],
    }
    index["index_sha256"] = sha256_bytes(chronik._canonical_bytes(index))
    index_path = bundle_dir / chronik.ARCHIVE_INDEX_FILENAME
    index_path.write_bytes(chronik._canonical_bytes(index) + b"\n")
    return {
        "source_path": source_path,
        "bundle_path": bundle_dir / bundle_file,
        "manifest_path": bundle_dir / manifest_file,
        "index_path": index_path,
        "index": index,
        "manifest": manifest,
    }


class ChronikAgentOutboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.old_enabled = os.environ.get(chronik.ENABLED_ENV)
        self.old_root = os.environ.get(chronik.STATE_ROOT_ENV)
        self.alert_root = self.root / "alert-outbox"
        alert_env = patch.dict(
            os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": str(self.alert_root)}
        )
        alert_env.start()
        self.addCleanup(alert_env.stop)
        import grabowski_alert_outbox as alert_outbox
        dispatch = patch.object(alert_outbox, "schedule_dispatch", return_value=False)
        dispatch.start()
        self.addCleanup(dispatch.stop)

    def tearDown(self):
        if self.old_enabled is None:
            os.environ.pop(chronik.ENABLED_ENV, None)
        else:
            os.environ[chronik.ENABLED_ENV] = self.old_enabled
        if self.old_root is None:
            os.environ.pop(chronik.STATE_ROOT_ENV, None)
        else:
            os.environ[chronik.STATE_ROOT_ENV] = self.old_root
        self.tmp.cleanup()

    def enable(self):
        os.environ[chronik.ENABLED_ENV] = "1"
        os.environ[chronik.STATE_ROOT_ENV] = str(self.root)

    def lines(self):
        files = sorted(self.root.glob("grabowski/chronik-outbox/*.jsonl"))
        self.assertTrue(files)
        return files[0].read_text(encoding="utf-8").splitlines()

    def test_disabled_by_default(self):
        os.environ.pop(chronik.ENABLED_ENV, None)
        os.environ[chronik.STATE_ROOT_ENV] = str(self.root)
        self.assertEqual(chronik.record_task_state(record(), "running"), {"enabled": False, "written": False})
        self.assertEqual(list(self.root.rglob("*.jsonl")), [])

    def test_default_failure_creates_private_grabowski_parent_with_normal_umask(self):
        os.environ.pop(chronik.ENABLED_ENV, None)
        os.environ[chronik.STATE_ROOT_ENV] = str(self.root)
        self.assertFalse((self.root / "grabowski").exists())
        previous_umask = os.umask(0o022)
        try:
            result = chronik.record_task_state(record(host="heim-pc"), "failed")
        finally:
            os.umask(previous_umask)
        self.assertTrue(result["written"])
        self.assertEqual(
            stat.S_IMODE((self.root / "grabowski").stat().st_mode), 0o700
        )
        self.assertEqual(
            stat.S_IMODE((self.root / "grabowski" / "chronik-outbox").stat().st_mode),
            0o700,
        )

    def test_default_capture_only_actionable_terminal_failures(self):
        os.environ.pop(chronik.ENABLED_ENV, None)
        os.environ[chronik.STATE_ROOT_ENV] = str(self.root)
        for state in ("launching", "running", "completed", "cancelled", "signalled"):
            self.assertEqual(
                chronik.record_task_state(record(host="heim-pc"), state),
                {"enabled": False, "written": False},
            )
        self.assertEqual(list(self.root.rglob("*.jsonl")), [])

        for i, (state, kind) in enumerate((
            ("failed", "agent.run.failed"),
            ("timed_out", "agent.run.timed_out"),
            ("outcome_unknown", "agent.run.blocked"),
        ), start=1):
            with self.subTest(state=state):
                ident = f"{i:024x}"
                value = record(
                    task_id=ident,
                    unit=f"grabowski-task-{ident}-a1.service",
                    host="heim-pc",
                    chronik_outbox_enabled=0,
                    argv=["private-command"],
                    cwd="/private/path",
                )
                first = chronik.record_task_state(value, state)
                second = chronik.record_task_state(value, state)
                self.assertTrue(first["enabled"])
                self.assertTrue(first["written"])
                self.assertEqual(second["written"], False)
                event_lines = Path(first["path"]).read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(event_lines), 1)
                event = json.loads(event_lines[0])
                self.assertEqual(event["kind"], kind)
                self.assertEqual(event["subject"], {"scope": "host", "host": "heim-pc"})
                self.assertEqual(event["data"]["operation"], "other")
                self.assertEqual(event["data"]["task_class"], "other")
                self.assertEqual(event["trust_tier"], "observed")
                self.assertNotIn("private-command", event_lines[0])
                self.assertNotIn("/private/path", event_lines[0])
                chronik._validate_agent_run_event_shape(event, label="unopted failure")

    def test_default_failure_capture_does_not_block_task_on_writer_error(self):
        os.environ.pop(chronik.ENABLED_ENV, None)
        occupied = self.root / "occupied"
        occupied.write_text("x", encoding="utf-8")
        os.environ[chronik.STATE_ROOT_ENV] = str(occupied)
        result = chronik.record_task_state_safely(
            record(host="heim-pc", chronik_outbox_enabled=0), "failed"
        )
        self.assertTrue(result["enabled"])
        self.assertFalse(result["written"])
        self.assertIn("error", result)

    def test_task_opt_in_writes_without_global_environment(self):
        os.environ.pop(chronik.ENABLED_ENV, None)
        os.environ.pop(chronik.STATE_ROOT_ENV, None)
        result = chronik.record_task_state(
            record(
                chronik_outbox_enabled=1,
                chronik_outbox_state_root=str(self.root),
                chronik_context_json={
                    "subject_scope": "host",
                    "host": "heim-pc",
                    "operation": "deploy",
                    "task_class": "deploy",
                },
            ),
            "running",
        )
        self.assertTrue(result["written"])
        event = json.loads(self.lines()[0])
        self.assertEqual(event["kind"], "agent.run.started")

    def test_routine_success_lifecycle_operations_are_filtered(self):
        self.enable()
        task_class_by_operation = {
            "implement": "coding",
            "review": "review",
            "runtime_verify": "runtime_verify",
            "other": "other",
        }
        for index, (operation, task_class) in enumerate(task_class_by_operation.items()):
            value = record(
                task_id=f"{index + 1:024x}",
                unit=f"grabowski-task-{index + 1:024x}-a1.service",
                chronik_context_json={
                    "subject_scope": "host",
                    "host": "heim-pc",
                    "operation": operation,
                    "task_class": task_class,
                },
            )
            self.assertEqual(
                chronik.record_task_state(value, "running"),
                {"enabled": True, "written": False},
            )
            self.assertEqual(
                chronik.record_task_state(value, "completed"),
                {"enabled": True, "written": False},
            )
        self.assertEqual(list(self.root.rglob("*.jsonl")), [])

    def test_arbitrary_operation_cannot_expand_high_value_admission(self):
        self.enable()
        value = record(
            chronik_context_json={
                "subject_scope": "host",
                "host": "heim-pc",
                "operation": "deploy-plus",
                "task_class": "other",
            }
        )
        self.assertEqual(
            chronik.record_task_state(value, "running"),
            {"enabled": True, "written": False},
        )
        self.assertEqual(
            chronik.record_task_state(value, "completed"),
            {"enabled": True, "written": False},
        )
        self.assertEqual(list(self.root.rglob("*.jsonl")), [])

    def test_high_value_operations_retain_start_and_completion_idempotently(self):
        self.enable()
        self.assertEqual(
            chronik.HIGH_VALUE_LIFECYCLE_OPERATIONS,
            frozenset({"deploy", "merge", "recovery"}),
        )
        for index, operation in enumerate(sorted(chronik.HIGH_VALUE_LIFECYCLE_OPERATIONS)):
            value = record(
                task_id=f"{index + 20:024x}",
                unit=f"grabowski-task-{index + 20:024x}-a1.service",
                chronik_context_json={
                    "subject_scope": "host",
                    "host": "heim-pc",
                    "operation": operation,
                    "task_class": operation,
                },
            )
            started = chronik.record_task_state(value, "running")
            started_retry = chronik.record_task_state(value, "running")
            completed = chronik.record_task_state(value, "completed")
            completed_retry = chronik.record_task_state(value, "completed")
            self.assertTrue(started["written"])
            self.assertFalse(started_retry["written"])
            self.assertTrue(completed["written"])
            self.assertFalse(completed_retry["written"])
            events = [
                json.loads(line)
                for line in Path(started["path"]).read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(
                [(event["kind"], event["data"]["operation"]) for event in events],
                [
                    ("agent.run.started", operation),
                    ("agent.run.completed", operation),
                ],
            )

    def test_terminal_failures_and_safety_block_are_always_retained(self):
        self.enable()
        cases = [
            ("failed", "agent.run.failed", "failed", None, "implement", "coding"),
            ("cancelled", "agent.run.cancelled", "cancelled", None, "review", "review"),
            ("timed_out", "agent.run.timed_out", "timed_out", None, "runtime_verify", "runtime_verify"),
            ("signalled", "agent.run.signalled", "signalled", None, "other", "other"),
            ("outcome_unknown", "agent.run.blocked", "blocked", "task-outcome-unknown", "implement", "coding"),
        ]
        for index, (state, kind, result, blocker_code, operation, task_class) in enumerate(cases):
            with self.subTest(state=state):
                value = record(
                    task_id=f"{index + 40:024x}",
                    unit=f"grabowski-task-{index + 40:024x}-a1.service",
                    chronik_context_json={
                        "subject_scope": "host",
                        "host": "heim-pc",
                        "operation": operation,
                        "task_class": task_class,
                    },
                )
                first = chronik.record_task_state(value, state)
                retry = chronik.record_task_state(value, state)
                self.assertTrue(first["written"])
                self.assertFalse(retry["written"])
                event = json.loads(Path(first["path"]).read_text(encoding="utf-8").splitlines()[0])
                self.assertEqual(event["schema_version"], "agent-run-event.v1")
                self.assertEqual(event["kind"], kind)
                self.assertEqual(event["data"]["result"], result)
                self.assertEqual(event["data"]["operation"], operation)
                self.assertEqual(event["data"]["task_class"], task_class)
                if blocker_code is None:
                    self.assertNotIn("blocker_code", event["data"])
                else:
                    self.assertEqual(event["data"]["blocker_code"], blocker_code)

    def test_repository_context_is_projected_without_raw_execution_data(self):
        self.enable()
        context = {
            "subject_scope": "repository",
            "repo": "heimgewebe/chronik",
            "operation": "merge",
            "task_class": "merge",
            "branch": "fix/target-identity",
            "head": "a" * 40,
        }
        chronik.record_task_state(record(host="local", chronik_context_json=json.dumps(context)), "completed")
        event = json.loads(self.lines()[0])
        self.assertEqual(event["subject"], {
            "scope": "repository", "repo": "heimgewebe/chronik",
            "branch": "fix/target-identity", "head": "a" * 40,
        })
        self.assertEqual(event["data"], {
            "result": "completed", "operation": "merge", "task_class": "merge",
        })
        rendered = json.dumps(event, sort_keys=True)
        self.assertNotIn("argv", rendered)
        self.assertNotIn("cwd", rendered)
        self.assertNotIn("environment", rendered)

    def test_repository_context_projects_optional_component_bureau_and_pr(self):
        self.enable()
        context = {
            "subject_scope": "repository",
            "repo": "heimgewebe/chronik",
            "operation": "deploy",
            "task_class": "deploy",
            "component": "task-runner",
            "bureau_task_id": "CCM-V1-T002",
            "pr_number": 306,
        }
        chronik.record_task_state(record(host="local", chronik_context_json=json.dumps(context)), "completed")
        event = json.loads(self.lines()[0])
        self.assertEqual(event["subject"], {
            "scope": "repository",
            "repo": "heimgewebe/chronik",
            "component": "task-runner",
            "bureau_task_id": "CCM-V1-T002",
            "pr_number": 306,
        })

    def test_host_context_never_fabricates_repository(self):
        self.enable()
        context = {
            "subject_scope": "host", "host": "heim-pc",
            "operation": "recovery", "task_class": "recovery",
        }
        chronik.record_task_state(record(host="heim-pc", chronik_context_json=json.dumps(context)), "failed")
        event = json.loads(self.lines()[0])
        self.assertEqual(event["subject"], {"scope": "host", "host": "heim-pc"})
        self.assertNotIn("repo", event["subject"])
        self.assertEqual(event["data"]["operation"], "recovery")
        self.assertEqual(event["data"]["task_class"], "recovery")

    def test_build_event_still_reconstructs_filtered_historical_projection(self):
        event = chronik.build_event(
            record(
                chronik_context_json={
                    "subject_scope": "host",
                    "host": "heim-pc",
                    "operation": "implement",
                    "task_class": "coding",
                }
            ),
            "completed",
        )
        self.assertEqual(event["kind"], "agent.run.completed")
        self.assertEqual(event["data"]["operation"], "implement")
        self.assertFalse(chronik._event_should_be_recorded(event))

    def test_legacy_v0_execution_failure_event_remains_readable(self):
        event = chronik.build_event(record(), "outcome_unknown")
        event["schema_version"] = "agent-run-event.v0"
        event["kind"] = "agent.run.blocked"
        event["data"]["result"] = "blocked"
        event["data"]["blocker_code"] = "task-failed"
        event["event_id"] = chronik.event_id(event)
        chronik._validate_agent_run_event_shape(event, label="legacy event")

    def test_v1_nonblocked_event_rejects_legacy_blocker_code(self):
        event = chronik.build_event(record(), "failed")
        event["data"]["blocker_code"] = "task-failed"
        event["event_id"] = chronik.event_id(event)
        with self.assertRaisesRegex(ValueError, "unexpected blocker code"):
            chronik._validate_agent_run_event_shape(event, label="v1 event")

    def test_deduplicates_same_event(self):
        self.enable()
        value = record(
            chronik_context_json={
                "subject_scope": "host",
                "host": "heim-pc",
                "operation": "recovery",
                "task_class": "recovery",
            }
        )
        chronik.record_task_state(value, "running")
        chronik.record_task_state(value, "running")
        self.assertEqual(len(self.lines()), 1)

    def test_event_ids_are_state_unique_and_retry_stable(self):
        value = record(host="local")
        started = chronik.build_event(value, "running")
        completed = chronik.build_event(value, "completed")
        blocked = chronik.build_event(value, "failed")
        self.assertEqual(started["event_id"], chronik.build_event(value, "running")["event_id"])
        self.assertEqual(len({started["event_id"], completed["event_id"], blocked["event_id"]}), 3)
        self.assertEqual(started["ts"], "2023-11-14T22:13:20Z")
        self.assertEqual(completed["ts"], "2023-11-14T22:16:40Z")

    def test_non_finite_persisted_timestamp_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "non-finite terminalized_at_unix"):
            chronik.build_event(record(terminalized_at_unix=float("nan")), "failed")

    def test_event_id_binds_timestamp_subject_and_data(self):
        base = record(host="local")
        original = chronik.build_event(base, "failed")
        later = chronik.build_event(record(host="local", terminalized_at_unix=1_700_000_201), "failed")
        changed_context = chronik.build_event(
            record(
                host="local",
                chronik_context_json={
                    "subject_scope": "host",
                    "host": "heim-pc",
                    "operation": "recovery",
                    "task_class": "recovery",
                },
            ),
            "failed",
        )
        self.assertNotEqual(original["event_id"], later["event_id"])
        self.assertNotEqual(original["event_id"], changed_context["event_id"])

    def test_recreated_outbox_event_is_byte_identical_for_same_task_projection(self):
        self.enable()
        value = record()
        first = chronik.record_task_state(value, "failed")
        path = Path(first["path"])
        original = path.read_bytes()
        path.unlink()
        second = chronik.record_task_state(value, "failed")
        self.assertTrue(second["written"])
        self.assertEqual(path.read_bytes(), original)

    def test_existing_event_id_with_different_payload_fails_closed(self):
        self.enable()
        value = record()
        event = chronik.build_event(value, "failed")
        path = chronik.outbox_path(event, self.root)
        changed = json.loads(json.dumps(event))
        changed["data"]["operation"] = "recovery"
        path.parent.mkdir(parents=True)
        path.write_text(chronik.canonical_json(changed) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "different payload"):
            chronik.append_unique(path, event)

    def test_archived_duplicate_is_not_recreated(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )

        self.assertFalse(chronik.append_unique(fixture["source_path"], event))
        self.assertFalse(fixture["source_path"].exists())
        lock_path = fixture["source_path"].parent / chronik.WRITER_COMPACTION_LOCK_FILENAME
        self.assertTrue(lock_path.is_file())
        self.assertEqual(lock_path.stat().st_mode & 0o777, 0o600)

    def test_archived_duplicate_matches_any_distinct_source_generation(self):
        self.enable()
        first_event = chronik.build_event(record(), "completed")
        first = write_archive_fixture(
            self.root, "grabowski_task-generation-a1.jsonl", [first_event]
        )
        second_event = chronik.build_event(
            record(
                task_id="d" * 24,
                unit="grabowski-task-" + "d" * 24 + "-a1.service",
            ),
            "completed",
        )
        second = write_archive_fixture(
            self.root, "grabowski_task-generation-a1.jsonl", [second_event]
        )
        manifests = [first["manifest"], second["manifest"]]
        manifest_paths = [first["manifest_path"], second["manifest_path"]]
        manifest_order = sorted(
            range(2), key=lambda index: manifest_paths[index].name
        )
        manifest_index_by_original = {
            original_index: sorted_index
            for sorted_index, original_index in enumerate(manifest_order)
        }
        index = {
            "schema_version": chronik.ARCHIVE_INDEX_SCHEMA,
            "domain": "agent.ledger",
            "manifest_count": 2,
            "source_count": 2,
            "manifests": [
                {
                    "file": manifest_paths[index].name,
                    "sha256": manifests[index]["manifest_sha256"],
                }
                for index in manifest_order
            ],
            "sources": sorted(
                [
                    {
                        "source_name": "grabowski_task-generation-a1.jsonl",
                        "source_sha256": manifests[index]["sources"][0][
                            "source_sha256"
                        ],
                        "event_ids": manifests[index]["sources"][0][
                            "event_ids"
                        ],
                        "manifest_index": manifest_index_by_original[index],
                    }
                    for index in range(2)
                ],
                key=lambda item: (
                    item["source_name"], item["source_sha256"]
                ),
            ),
            "historical_only": True,
            "authoritative": False,
            "reconstructible": True,
            "does_not_establish": ["writer_authority"],
        }
        index["index_sha256"] = sha256_bytes(chronik._canonical_bytes(index))
        second["index_path"].write_bytes(
            chronik._canonical_bytes(index) + b"\n"
        )

        self.assertFalse(
            chronik.append_unique(second["source_path"], first_event)
        )
        self.assertFalse(
            chronik.append_unique(second["source_path"], second_event)
        )
        self.assertFalse(second["source_path"].exists())

    def test_archived_source_allows_disjoint_successor_generation(self):
        self.enable()
        archived = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [archived]
        )
        successor = chronik.build_event(
            record(terminalized_at_unix=1_700_000_400), "completed"
        )
        self.assertNotEqual(successor["event_id"], archived["event_id"])

        self.assertTrue(chronik.append_unique(fixture["source_path"], successor))
        self.assertEqual(
            [json.loads(line) for line in fixture["source_path"].read_text().splitlines()],
            [successor],
        )
        self.assertFalse(chronik.append_unique(fixture["source_path"], successor))

    def test_archived_event_id_payload_mismatch_fails_closed(self):
        self.enable()
        archived = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [archived]
        )
        forged = json.loads(json.dumps(archived))
        forged["data"]["operation"] = "recovery"

        with self.assertRaisesRegex(ValueError, "event_id does not match payload"):
            chronik.append_unique(fixture["source_path"], forged)
        self.assertFalse(fixture["source_path"].exists())

    def assert_preserved_with_archive_failure(self, fixture, event, message):
        written, failure = chronik._append_unique(fixture["source_path"], event)
        self.assertTrue(written)
        self.assertIsNotNone(failure)
        self.assertEqual(failure["status"], "unverified")
        self.assertRegex(failure["error"], message)
        self.assertEqual(
            [json.loads(line) for line in fixture["source_path"].read_text().splitlines()],
            [event],
        )
        return failure

    def test_missing_archive_index_with_manifests_preserves_event(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-missing-index-a1.jsonl", [event]
        )
        fixture["index_path"].unlink()

        self.assert_preserved_with_archive_failure(fixture, event, "index is missing")

    def test_archive_index_must_cover_every_manifest(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-extra-manifest-a1.jsonl", [event]
        )
        extra = fixture["manifest_path"].with_name("extra.manifest.json")
        extra.write_bytes(fixture["manifest_path"].read_bytes())

        self.assert_preserved_with_archive_failure(
            fixture, event, "cover all bundle manifests"
        )

    def test_corrupt_archive_index_preserves_event(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )
        fixture["index_path"].write_text("{broken\n", encoding="utf-8")

        self.assert_preserved_with_archive_failure(fixture, event, "invalid JSON")

    def test_manifest_or_bundle_mismatch_preserves_event(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )
        fixture["bundle_path"].write_bytes(b"changed\n")

        self.assert_preserved_with_archive_failure(
            fixture, event, "bundle content mismatch"
        )

    def test_damaged_manifest_preserves_event(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )
        fixture["manifest_path"].write_text("{\n", encoding="utf-8")

        self.assert_preserved_with_archive_failure(fixture, event, ".+")

    def test_unverified_archive_append_is_repeatable_without_duplicates(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )
        fixture["index_path"].unlink()

        self.assertTrue(chronik.append_unique(fixture["source_path"], event))
        written, failure = chronik._append_unique(fixture["source_path"], event)
        self.assertFalse(written)
        self.assertIsNotNone(failure)
        self.assertEqual(len(fixture["source_path"].read_text().splitlines()), 1)

    def test_unverified_archive_still_rejects_conflicting_loose_payload(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )
        fixture["index_path"].unlink()
        changed = json.loads(json.dumps(event))
        changed["data"]["operation"] = "recovery"
        fixture["source_path"].write_text(
            chronik.canonical_json(changed) + "\n", encoding="utf-8"
        )

        with self.assertRaisesRegex(ValueError, "different payload"):
            chronik.append_unique(fixture["source_path"], event)

    def test_unverified_archive_keeps_disjoint_events_and_interrupted_compaction(self):
        # A compaction interrupted after publishing a bundle but before the
        # index refresh leaves an uncovered manifest. New events must survive.
        self.enable()
        archived = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [archived]
        )
        orphan = fixture["manifest_path"].with_name("grabowski-" + "e" * 64 + ".manifest.json")
        orphan.write_bytes(fixture["manifest_path"].read_bytes())
        successor = chronik.build_event(
            record(terminalized_at_unix=1_700_000_400), "completed"
        )
        written, failure = chronik._append_unique(fixture["source_path"], successor)
        self.assertTrue(written)
        self.assertRegex(failure["error"], "cover all bundle manifests")

    def test_manifest_cache_invalidates_after_bundle_change(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )
        self.assertFalse(chronik.append_unique(fixture["source_path"], event))
        fixture["bundle_path"].write_bytes(b"changed after cache\n")

        self.assert_preserved_with_archive_failure(
            fixture, event, "bundle content mismatch"
        )

    def test_cache_invalidates_on_ctime_when_size_and_mtime_are_restored(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-ctime-a1.jsonl", [event]
        )
        self.assertFalse(chronik.append_unique(fixture["source_path"], event))
        bundle = fixture["bundle_path"]
        original = bundle.read_bytes()
        original_stat = bundle.stat()
        tampered = bytearray(original)
        tampered[0] ^= 1
        bundle.write_bytes(tampered)
        os.utime(
            bundle,
            ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns),
        )

        self.assert_preserved_with_archive_failure(fixture, event, ".+")

    def test_unchanged_archive_cache_avoids_reloading_large_files(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-cached-a1.jsonl", [event]
        )
        self.assertFalse(chronik.append_unique(fixture["source_path"], event))

        with patch.object(
            chronik, "_read_regular_file", wraps=chronik._read_regular_file
        ) as reader:
            self.assertFalse(
                chronik.append_unique(fixture["source_path"], event)
            )

        reader.assert_not_called()
        self.assertFalse(fixture["source_path"].exists())

    def test_archive_index_cache_invalidates_after_atomic_replace(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        fixture = write_archive_fixture(
            self.root, "grabowski_task-archived-a1.jsonl", [event]
        )
        self.assertFalse(chronik.append_unique(fixture["source_path"], event))
        replacement = fixture["index_path"].with_name("replacement.json")
        replacement.write_text("{broken\n", encoding="utf-8")
        os.replace(replacement, fixture["index_path"])

        self.assert_preserved_with_archive_failure(fixture, event, "invalid JSON")

    def test_non_archived_source_still_writes_normally(self):
        self.enable()
        archived = chronik.build_event(record(), "completed")
        write_archive_fixture(
            self.root, "grabowski_task-other-a1.jsonl", [archived]
        )
        event = chronik.build_event(
            record(task_id="c" * 24, unit="grabowski-task-" + "c" * 24 + "-a1.service"),
            "completed",
        )
        path = chronik.outbox_path(event, self.root)

        self.assertTrue(chronik.append_unique(path, event))
        self.assertTrue(path.is_file())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_writer_rejects_symlinked_outbox_directory(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        source_dir = self.root / "grabowski" / "chronik-outbox"
        target = self.root / "redirected-outbox"
        source_dir.parent.mkdir(parents=True)
        target.mkdir()
        source_dir.symlink_to(target, target_is_directory=True)
        path = source_dir / "grabowski_task-symlink-a1.jsonl"

        with self.assertRaisesRegex(ValueError, "must be real"):
            chronik.append_unique(path, event)

        self.assertEqual(list(target.iterdir()), [])

    def test_writer_rejects_hardlinked_compaction_lock(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        source_dir = self.root / "grabowski" / "chronik-outbox"
        source_dir.mkdir(parents=True, mode=0o700)
        origin = self.root / "shared-lock"
        origin.write_text("", encoding="utf-8")
        os.chmod(origin, 0o600)
        os.link(origin, source_dir / chronik.WRITER_COMPACTION_LOCK_FILENAME)
        path = source_dir / "grabowski_task-hardlink-a1.jsonl"

        with self.assertRaisesRegex(ValueError, "private owned file"):
            chronik.append_unique(path, event)

        self.assertFalse(path.exists())

    def test_writer_waits_for_compaction_lock(self):
        self.enable()
        event = chronik.build_event(record(), "completed")
        path = chronik.outbox_path(event, self.root)
        started = threading.Event()
        completed = threading.Event()
        results = []

        def writer():
            started.set()
            results.append(chronik.append_unique(path, event))
            completed.set()

        with chronik._writer_compaction_lock(path.parent):
            thread = threading.Thread(target=writer)
            thread.start()
            self.assertTrue(started.wait(1))
            time.sleep(0.05)
            self.assertFalse(completed.is_set())
        thread.join(1)

        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [True])
        self.assertTrue(path.is_file())

    def test_writer_lock_wait_is_bounded_and_safe_wrapper_reports_error(self):
        self.enable()
        value = record(
            chronik_context_json={
                "subject_scope": "host",
                "host": "heim-pc",
                "operation": "deploy",
                "task_class": "deploy",
            }
        )
        path = chronik.outbox_path(
            chronik.build_event(value, "completed"), self.root
        )

        with patch.object(
            chronik, "WRITER_COMPACTION_LOCK_TIMEOUT_SECONDS", 0.05
        ):
            with chronik._writer_compaction_lock(path.parent):
                started = time.monotonic()
                result = chronik.record_task_state_safely(value, "completed")
                elapsed = time.monotonic() - started

        self.assertLess(elapsed, 0.5)
        self.assertFalse(result["written"])
        self.assertIn("acquisition timed out", result["error"])
        self.assertFalse(path.exists())

    def test_failure_is_non_blocking(self):
        bad_root = self.root / "occupied"
        bad_root.write_text("x", encoding="utf-8")
        os.environ[chronik.ENABLED_ENV] = "1"
        os.environ[chronik.STATE_ROOT_ENV] = str(bad_root)
        result = chronik.record_task_state_safely(
            record(
                chronik_context_json={
                    "subject_scope": "host",
                    "host": "heim-pc",
                    "operation": "deploy",
                    "task_class": "deploy",
                }
            ),
            "running",
        )
        self.assertFalse(result["written"])
        self.assertIn("error", result)


class ChronikWriteFailureReportingTests(unittest.TestCase):
    """Write-path failures must be visible, counted and deduplicated."""

    setUp = ChronikAgentOutboxTests.setUp
    tearDown = ChronikAgentOutboxTests.tearDown
    enable = ChronikAgentOutboxTests.enable

    def failure_log(self):
        path = self.root / "grabowski" / chronik.WRITE_FAILURE_LOG_FILENAME
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def alerts(self):
        if not self.alert_root.exists():
            return []
        return sorted(self.alert_root.glob("*.json"))

    def broken_index_fixture(self, value, state):
        event = chronik.build_event(value, state)
        path = chronik.outbox_path(event, self.root)
        other = chronik.build_event(
            record(task_id="f" * 24, unit="grabowski-task-" + "f" * 24 + "-a1.service"),
            state,
        )
        fixture = write_archive_fixture(self.root, path.name, [other])
        fixture["index_path"].unlink()
        return event, path

    def test_archive_failure_preserves_event_and_is_reported(self):
        self.enable()
        value = record()
        event, path = self.broken_index_fixture(value, "failed")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            result = chronik.record_task_state_safely(value, "failed")

        self.assertTrue(result["written"])
        self.assertEqual(result["archive_check"]["status"], "unverified")
        report = result["failure_report"]
        self.assertTrue(report["reported"])
        self.assertTrue(report["logged"])
        self.assertTrue(report["alert_queued"])
        self.assertIn(event["event_id"], path.read_text())
        journal = [
            line for line in stderr.getvalue().splitlines()
            if line.startswith(chronik.WRITE_FAILURE_LOG_PREFIX)
        ]
        self.assertEqual(len(journal), 1)
        entry = json.loads(journal[0][len(chronik.WRITE_FAILURE_LOG_PREFIX):])
        self.assertEqual(entry["stage"], "archive-check")
        self.assertTrue(entry["written"])
        self.assertEqual(entry["task_id"], "a" * 24)
        self.assertEqual(self.failure_log(), [entry])
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(
            (self.root / "grabowski" / chronik.WRITE_FAILURE_LOG_FILENAME).stat().st_mode & 0o777,
            0o600,
        )

    def test_repeated_failure_is_counted_but_alerted_once_per_day(self):
        self.enable()
        value = record()
        self.broken_index_fixture(value, "failed")
        with redirect_stderr(io.StringIO()):
            first = chronik.record_task_state_safely(value, "failed")
            second = chronik.record_task_state_safely(value, "failed")

        self.assertTrue(first["written"])
        self.assertFalse(second["written"])
        self.assertEqual(
            first["failure_report"]["fingerprint"],
            second["failure_report"]["fingerprint"],
        )
        self.assertEqual(len(self.failure_log()), 2)
        self.assertEqual(len(self.alerts()), 1)

    def test_writer_exception_is_reported_with_stage(self):
        self.enable()
        value = record()
        path = chronik.outbox_path(chronik.build_event(value, "failed"), self.root)
        with patch.object(chronik, "WRITER_COMPACTION_LOCK_TIMEOUT_SECONDS", 0.05), \
                chronik._writer_compaction_lock(path.parent), \
                redirect_stderr(io.StringIO()):
            result = chronik.record_task_state_safely(value, "failed")

        self.assertFalse(result["written"])
        self.assertTrue(result["failure_report"]["reported"])
        [entry] = self.failure_log()
        self.assertEqual(entry["stage"], "agent-event")
        self.assertEqual(entry["error_class"], "TimeoutError")
        self.assertFalse(entry["written"])

    def test_knowledge_capture_failure_is_reported(self):
        self.enable()
        with patch.object(
            chronik, "capture_terminal_knowledge", side_effect=ValueError("boom")
        ), redirect_stderr(io.StringIO()):
            result = chronik.record_task_state_safely(record(), "failed")

        capture = result["knowledge_capture"]
        self.assertEqual(capture["classification"], "capture_missing_or_invalid")
        self.assertTrue(capture["failure_report"]["reported"])
        self.assertEqual(self.failure_log()[-1]["stage"], "knowledge")

    def test_reporting_never_raises_when_alerting_or_logging_fails(self):
        self.enable()
        with patch.object(
            chronik, "_alert_write_failure", side_effect=RuntimeError("down")
        ), patch.object(chronik, "MAX_WRITE_FAILURE_LOG_BYTES", 10), \
                redirect_stderr(io.StringIO()):
            report = chronik.report_write_failure(
                record(), "failed", stage="agent-event",
                error_class="OSError", error="x", written=False,
            )
        self.assertTrue(report["reported"])
        self.assertFalse(report["logged"])
        self.assertFalse(report["alert_queued"])

    def test_fifo_at_failure_log_path_does_not_block_reporting(self):
        self.enable()
        log_path = chronik._write_failure_log_path(record())
        log_path.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(log_path, 0o600)
        with redirect_stderr(io.StringIO()):
            report = chronik.report_write_failure(
                record(), "failed", stage="agent-event",
                error_class="OSError", error="x", written=False,
            )
        self.assertTrue(report["reported"])
        self.assertFalse(report["logged"])
        self.assertTrue(report["alert_queued"])

    def test_successful_write_reports_nothing(self):
        self.enable()
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            result = chronik.record_task_state_safely(record(), "failed")
        self.assertTrue(result["written"])
        self.assertNotIn("failure_report", result)
        self.assertNotIn(chronik.WRITE_FAILURE_LOG_PREFIX, stderr.getvalue())
        self.assertEqual(self.failure_log(), [])
        self.assertEqual(self.alerts(), [])


class PlexerFlushTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.old_url = os.environ.get(chronik.PLEXER_EVENTS_URL_ENV)

    def tearDown(self):
        if self.old_url is None:
            os.environ.pop(chronik.PLEXER_EVENTS_URL_ENV, None)
        else:
            os.environ[chronik.PLEXER_EVENTS_URL_ENV] = self.old_url
        self.tmp.cleanup()

    def test_plexer_url_normalization(self):
        self.assertEqual(
            chronik.plexer_events_url("http://plexer.local"),
            "http://plexer.local/v1/events",
        )
        self.assertEqual(
            chronik.plexer_events_url("http://plexer.local/v1/events/"),
            "http://plexer.local/v1/events",
        )

    def test_missing_plexer_url_is_non_blocking(self):
        os.environ.pop(chronik.PLEXER_EVENTS_URL_ENV, None)
        result = chronik.send_event_to_plexer_safely({"kind": "agent.run.completed"})
        self.assertFalse(result["configured"])
        self.assertFalse(result["sent"])

    def test_send_event_posts_json_to_plexer(self):
        class Response:
            status = 202

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def getcode(self):
                return self.status

        seen = {}

        def fake_urlopen(request, timeout):
            seen["url"] = request.full_url
            seen["body"] = request.data.decode("utf-8")
            seen["timeout"] = timeout
            return Response()

        event = {"schema_version": "agent-run-event.v0", "kind": "agent.run.completed", "data": {"result": "completed"}}
        with patch.object(chronik, "urlopen", fake_urlopen):
            result = chronik.send_event_to_plexer(event, url="http://plexer.local", timeout_seconds=2.5)

        self.assertTrue(result["sent"])
        self.assertEqual(result["status_code"], 202)
        self.assertEqual(seen["url"], "http://plexer.local/v1/events")
        self.assertEqual(json.loads(seen["body"]), event)
        self.assertEqual(seen["timeout"], 2.5)

    def test_flush_outbox_file_is_non_destructive(self):
        event = chronik.build_event(record(), "completed")
        self.assertIsNotNone(event)
        path = self.root / "event.jsonl"
        path.write_text(chronik.canonical_json(event) + "\n", encoding="utf-8")

        with patch.object(chronik, "send_event_to_plexer_safely", return_value={"sent": True}):
            result = chronik.flush_outbox_file_to_plexer(path, url="http://plexer.local")

        self.assertEqual(result["events"], 1)
        self.assertEqual(result["sent"], 1)
        self.assertTrue(path.exists())
        self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 1)


class ChronikKnowledgeCaptureTests(unittest.TestCase):
    setUp = ChronikAgentOutboxTests.setUp
    tearDown = ChronikAgentOutboxTests.tearDown
    enable = ChronikAgentOutboxTests.enable

    def test_high_value_task_queues_knowledge_idempotently(self):
        self.enable()
        value = record(
            task_id="e" * 24, unit="grabowski-task-" + "e" * 24 + "-a1.service",
            argv=["private-command", "password=never-log-me"],
            cwd="/home/private/undisclosed",
            chronik_context_json={
                "subject_scope": "repository", "repo": "heimgewebe/commonthing",
                "operation": "deploy", "task_class": "deploy", "pr_number": 2070,
            },
        )
        missing = chronik.terminal_knowledge_capture_status(value, "failed")
        self.assertEqual(missing["classification"], "capture_missing")
        first = chronik.record_task_state_safely(value, "failed")
        retry = chronik.record_task_state_safely(value, "failed")
        self.assertEqual(first["knowledge_capture"]["classification"], "queued_unverified")
        self.assertFalse(first["knowledge_capture"]["ledger_verified"])
        self.assertTrue(first["knowledge_capture"]["new"])
        self.assertFalse(retry["knowledge_capture"]["new"])
        path = (self.root / "grabowski" / "chronik-outbox" / "knowledge" /
                (first["knowledge_capture"]["event_id"][7:] + ".json"))
        knowledge = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(knowledge["knowledge_type"], "operation")
        self.assertEqual(knowledge["epistemic_status"], "observed")
        self.assertEqual(knowledge["source"]["system"], "heimgewebe/grabowski")
        self.assertEqual(knowledge["subject"]["repo"], "heimgewebe/commonthing")
        self.assertEqual(knowledge["subject"]["pr_number"], 2070)
        self.assertEqual(knowledge["evidence_refs"], ["grabowski-task:" + "e"*24])
        self.assertNotIn("private-command", path.read_text(encoding="utf-8"))
        self.assertNotIn("password=", path.read_text(encoding="utf-8"))
        self.assertNotIn("undisclosed", path.read_text(encoding="utf-8"))

    def test_trivial_and_nonterminal_tasks_are_not_knowledge(self):
        self.enable()
        context = {"subject_scope": "host", "host": "heim-pc",
                   "operation": "other", "task_class": "other"}
        value = record(chronik_context_json=context)
        self.assertEqual(
            chronik.terminal_knowledge_capture_status(value, "completed")["classification"],
            "not_required",
        )
        self.assertNotIn("knowledge_capture", chronik.record_task_state_safely(value, "completed"))
        high = record(chronik_context_json={**context, "operation": "merge"})
        self.assertEqual(chronik.capture_terminal_knowledge(high, "running")["classification"],
                         "not_required")
        self.assertEqual(list(self.root.rglob("knowledge/*.json")), [])

    def test_outcome_unknown_is_refreshable_not_terminal_knowledge(self):
        self.enable()
        value = record(chronik_context_json={
            "subject_scope": "host", "host": "heim-pc",
            "operation": "merge", "task_class": "merge",
        })
        for observed_at in (1_700_000_100, 1_700_000_500):
            value["updated_at_unix"] = observed_at
            status = chronik.record_task_state_safely(value, "outcome_unknown")
            self.assertNotIn("knowledge_capture", status)
            self.assertEqual(
                chronik.terminal_knowledge_capture_status(value, "outcome_unknown")["classification"],
                "not_required",
            )
        self.assertEqual(list(self.root.rglob("knowledge/*.json")), [])
        self.assertEqual(
            chronik.capture_terminal_knowledge(value, "timed_out")["classification"],
            "queued_unverified",
        )

    def test_component_with_spaces_and_unicode_uses_task_metadata_contract(self):
        self.enable()
        component = "deploy worker – München"
        value = record(chronik_context_json={
            "subject_scope": "repository", "repo": "heimgewebe/chronik",
            "operation": "deploy", "task_class": "deploy",
            "component": component,
        })
        result = chronik.capture_terminal_knowledge(value, "failed")
        self.assertEqual(result["classification"], "queued_unverified")
        path = (self.root / "grabowski" / "chronik-outbox" / "knowledge" /
                (result["event_id"][7:] + ".json"))
        self.assertEqual(
            json.loads(path.read_text(encoding="utf-8"))["subject"]["component"],
            component,
        )
        self.assertEqual(
            chronik.capture_terminal_knowledge(value, "failed")["new"], False
        )

    def test_completed_high_value_task_is_not_repeated_as_knowledge(self):
        self.enable()
        value = record(chronik_context_json={
            "subject_scope": "repository", "repo": "heimgewebe/chronik",
            "operation": "deploy", "task_class": "deploy",
        })
        self.assertIsNone(chronik.build_terminal_knowledge(value, "completed"))
        self.assertEqual(
            chronik.terminal_knowledge_capture_status(value, "completed")["classification"],
            "not_required",
        )
        result = chronik.record_task_state_safely(value, "completed")
        self.assertTrue(result["written"])
        self.assertEqual(result["kind"], "agent.run.completed")
        self.assertNotIn("knowledge_capture", result)
        self.assertEqual(list(self.root.rglob("knowledge/*.json")), [])
        for state in ("failed", "cancelled", "timed_out", "signalled"):
            with self.subTest(state=state):
                self.assertIsNotNone(chronik.build_terminal_knowledge(value, state))

    def test_completed_task_stays_knowledge_when_run_events_are_off(self):
        os.environ[chronik.STATE_ROOT_ENV] = str(self.root)
        os.environ.pop(chronik.ENABLED_ENV, None)
        value = record(chronik_context_json={
            "subject_scope": "repository", "repo": "heimgewebe/chronik",
            "operation": "deploy", "task_class": "deploy",
        })
        result = chronik.record_task_state_safely(value, "completed")
        self.assertFalse(result["enabled"])
        self.assertEqual(result["knowledge_capture"]["classification"], "queued_unverified")

    def test_missing_and_invalid_capture_are_detectable(self):
        self.enable()
        value = record(chronik_context_json={
            "subject_scope": "host", "host": "heim-pc",
            "operation": "recovery", "task_class": "recovery",
        })
        self.assertEqual(chronik.terminal_knowledge_capture_status(
            value, "failed")["classification"], "capture_missing")
        captured = chronik.capture_terminal_knowledge(value, "failed")
        self.assertEqual(captured["classification"], "queued_unverified")
        path = (self.root / "grabowski" / "chronik-outbox" / "knowledge" /
                (captured["event_id"][7:] + ".json"))
        path.write_text('{"invalid":true}\n', encoding="utf-8")
        self.assertEqual(chronik.terminal_knowledge_capture_status(
            value, "failed")["classification"], "capture_invalid")
        result = chronik.record_task_state_safely(value, "failed")
        self.assertEqual(result["knowledge_capture"]["classification"],
                         "capture_missing_or_invalid")

    def test_outbox_disk_failure_does_not_stop_task_terminalization(self):
        occupied = self.root / "occupied"
        occupied.write_text("block all writes", encoding="utf-8")
        os.environ[chronik.STATE_ROOT_ENV] = str(occupied)
        value = record(chronik_context_json={
            "subject_scope": "host", "host": "heim-pc",
            "operation": "deploy", "task_class": "deploy",
        })
        result = chronik.record_task_state_safely(value, "completed")
        self.assertFalse(result["written"])
        self.assertEqual(result["knowledge_capture"]["classification"],
                         "capture_missing_or_invalid")
        self.assertFalse(result["knowledge_capture"]["ledger_verified"])


    def test_task_status_exposes_missing_and_queued_capture(self):
        from test_tasks import tasks

        self.enable()
        task_id = "f" * 24
        value = record(
            task_id=task_id, state="failed",
            chronik_context_json={
                "subject_scope": "host", "host": "heim-pc",
                "operation": "recovery", "task_class": "recovery",
            },
        )
        with (
            patch.object(tasks.operator, "_require_operator_mutation", return_value=None),
            patch.object(tasks, "_task_row_after_scope_snapshot", return_value=value),
            patch.object(tasks, "_observe", return_value={"state": "failed"}),
            patch.object(tasks, "_effective_observed_state", return_value="failed"),
            patch.object(tasks, "_maintain_record_resources", return_value=None),
            patch.object(tasks, "_set_state", return_value=value),
            patch.object(tasks, "_public", return_value={"task_id": task_id, "state": "failed"}),
            patch("grabowski_task_attention.terminal_closeout_plan", return_value={}),
        ):
            status = tasks._task_status_after_mutation_guard.__wrapped__(task_id, {})
            self.assertEqual(
                status["chronik_knowledge_capture"]["classification"], "capture_missing"
            )
            chronik.capture_terminal_knowledge(value, "failed")
            status = tasks._task_status_after_mutation_guard.__wrapped__(task_id, {})
            self.assertEqual(
                status["chronik_knowledge_capture"]["classification"], "queued_unverified"
            )
            self.assertFalse(status["chronik_knowledge_capture"]["ledger_verified"])



    def test_new_knowledge_directory_and_identical_replay_are_durable(self):
        self.enable()
        value = record(chronik_context_json={
            "subject_scope": "host", "host": "heim-pc",
            "operation": "recovery", "task_class": "recovery",
        })
        source_dir = self.root / "grabowski" / "chronik-outbox" / "knowledge"
        calls = []
        original = os.fsync

        def observe(fd):
            calls.append(os.readlink(f"/proc/self/fd/{fd}"))
            return original(fd)

        with patch.object(chronik.os, "fsync", side_effect=observe):
            first = chronik.capture_terminal_knowledge(value, "failed")
        self.assertTrue(first["new"])
        event_path = source_dir / (first["event_id"][7:] + ".json")
        for expected in (event_path, source_dir, source_dir.parent, source_dir.parent.parent):
            self.assertIn(str(expected.resolve()), calls)

        calls.clear()
        with patch.object(chronik.os, "fsync", side_effect=observe):
            replay = chronik.capture_terminal_knowledge(value, "failed")
        self.assertFalse(replay["new"])
        for expected in (event_path, source_dir, source_dir.parent, source_dir.parent.parent):
            self.assertIn(str(expected.resolve()), calls)

    def test_uncertain_directory_fsync_is_recovered_on_replay(self):
        self.enable()
        value = record(chronik_context_json={
            "subject_scope": "host", "host": "heim-pc",
            "operation": "deploy", "task_class": "deploy",
        })
        outbox_root = self.root / "grabowski" / "chronik-outbox"
        original = os.fsync
        failed = False

        def fail_parent_once(fd):
            nonlocal failed
            target = os.readlink(f"/proc/self/fd/{fd}")
            if target == str(outbox_root.parent) and not failed:
                failed = True
                raise OSError("knowledge parent directory durability uncertain")
            return original(fd)

        with patch.object(chronik.os, "fsync", side_effect=fail_parent_once):
            with self.assertRaisesRegex(OSError, "durability uncertain"):
                chronik.capture_terminal_knowledge(value, "failed")
        self.assertTrue(failed)
        self.assertEqual(len(list((outbox_root / "knowledge").glob("*.json"))), 1)

        retried = chronik.capture_terminal_knowledge(value, "failed")
        self.assertFalse(retried["new"])
        self.assertEqual(retried["classification"], "queued_unverified")

    def test_fifo_outbox_source_cannot_block_status_or_replay(self):
        self.enable()
        value = record(chronik_context_json={
            "subject_scope": "host", "host": "heim-pc",
            "operation": "merge", "task_class": "merge",
        })
        event = chronik.build_terminal_knowledge(value, "failed")
        self.assertIsNotNone(event)
        path = self.root / "grabowski" / "chronik-outbox" / "knowledge" / (
            event["event_id"][7:] + ".json"
        )
        path.parent.mkdir(parents=True, mode=0o700)
        os.mkfifo(path, 0o600)
        self.assertEqual(
            chronik.terminal_knowledge_capture_status(value, "failed")["classification"],
            "capture_invalid",
        )
        with self.assertRaises(ValueError):
            chronik.capture_terminal_knowledge(value, "failed")


if __name__ == "__main__":
    unittest.main()
