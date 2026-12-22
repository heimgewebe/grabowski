from __future__ import annotations

from contextlib import nullcontext
import fcntl
import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace

import tempfile
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_chronik_outbox_release as release


OLD = "1" * 40
NEW = "2" * 40


def params(**changes):
    return {"expected_current": OLD, "target_revision": NEW,
            "compatible_revision": NEW, "compatibility_evidence_sha256": "a" * 64,
            "compatibility_task_id": "b" * 24, **changes}


class ChronikReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp_path = Path(directory.name)

    def patch_attr(self, target, attribute, value):
        patcher = patch.object(target, attribute, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def patch_item(self, target, key, value):
        patcher = patch.dict(target, {key: value})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_plan_has_fixed_scope_no_caller_executable(self):
        p = release.plan(params())
        assert p["operation"] == release.OPERATION
        assert len(p["resource_keys"]) == 7
        assert "path:/home/alex/.local/lib/chronik/current" in p["resource_keys"]
        assert set(k for k in p["resource_keys"] if k.startswith("service:")) == {
            "service:user-systemd:" + name for name in release.UNITS}
        for change in ({"argv": ["sh"]}, {"target_revision": "main"}, {"expected_current": "../other"}):
            with self.assertRaises(release.ReleaseError):
                release.plan(params(**change))
        assert release.identity(params()) == release.identity(params(compatibility_evidence_sha256="b" * 64))


    def test_native_git_reads_disable_index_refresh_fsmonitor_and_lazy_fetch(self):
        calls = []
        self.patch_attr(release, "command", lambda *argv, **kw: calls.append(argv) or b"")
        release.git("status", "--porcelain")
        release.git("archive", "--format=tar", NEW)
        for argv in calls:
            assert argv[:5] == (
                "git", "--no-optional-locks", "--no-lazy-fetch",
                "-c", "core.fsmonitor=false",
            )
            assert argv[5:7] == ("-C", str(release.REPO))


    def test_present_failed_main_check_cannot_fallback(self):
        def gh(_):
            return {"total_count": 1, "check_runs": [{"name": "required-present", "head_sha": NEW,
                    "id": 8, "status": "completed", "conclusion": "failure", "app": {"id": 2}}]}
        self.patch_attr(release, "gh", gh)
        with self.assertRaisesRegex(release.ReleaseError, "present required check"):
            release.required_checks(NEW, [("absent", None), ("required-present", 2)])


    def test_missing_check_vs_incomplete_inventory(self):
        self.patch_attr(release, "gh", lambda _: {"total_count": 0, "check_runs": []})
        assert release.required_checks(NEW, [("aggregate", None)]) is None
        self.patch_attr(release, "gh", lambda _: {"total_count": 1, "check_runs": []})
        with self.assertRaisesRegex(release.ReleaseError, "incomplete"):
            release.required_checks(NEW, [("aggregate", None)])


    def test_required_checks_latest_exact_head_and_app(self):
        def check(i, head, app, result):
            return {"name": "ci", "id": i, "head_sha": head, "app": {"id": app},
                    "status": "completed", "conclusion": result}
        items = [check(1, NEW, 2, "failure"), check(2, NEW, 2, "success"),
                 check(3, OLD, 2, "failure"), check(4, NEW, 3, "failure")]
        self.patch_attr(release, "gh", lambda _: {"total_count": len(items), "check_runs": items})
        assert release.required_checks(NEW, [("ci", 2)]) == [
            {"context": "ci", "id": 2, "head": NEW, "app_id": 2, "conclusion": "success"}]


    def test_grant_readback_is_current_and_revocable(self):
        tmp_path = self.tmp_path
        state = tmp_path / "state"
        (state / "bureau").mkdir(parents=True)
        self.patch_attr(release, "STATE", state)
        grant = {"scope": "exact owner-delegated fixture", "revocable": True}
        spec = {"metadata": {"rollout_authority_contract": grant}}
        self.patch_attr(release, "GRANT_SHA256", release.digest(grant))
        with sqlite3.connect(state / "bureau/bureau.sqlite3") as c:
            c.executescript("CREATE TABLE task_specs(task_id,current_revision,spec_sha256);"
                            "CREATE TABLE task_spec_revisions(task_id,revision,spec_json);")
            c.execute("INSERT INTO task_specs VALUES(?,?,?)",
                      (release.BUREAU_TASK, 5, release.digest(spec)))
            c.execute("INSERT INTO task_spec_revisions VALUES(?,?,?)",
                      (release.BUREAU_TASK, 5, release.canonical(spec)))
        assert release.grant()["revision"] == 5
        with sqlite3.connect(state / "bureau/bureau.sqlite3") as c:
            revoked = {"metadata": {}}
            c.execute("UPDATE task_specs SET current_revision=6,spec_sha256=?", (release.digest(revoked),))
            c.execute("INSERT INTO task_spec_revisions VALUES(?,?,?)",
                      (release.BUREAU_TASK, 6, release.canonical(revoked)))
        with self.assertRaisesRegex(release.ReleaseError, "changed or revoked"):
            release.grant()


    def test_compatibility_requires_existing_source_and_interpreter_bound_task(self):
        tmp_path = self.tmp_path
        from grabowski_command_identity import argv_sha256
        state = tmp_path / "state"
        (state / "grabowski").mkdir(parents=True)
        self.patch_attr(release, "STATE", state)
        self.patch_attr(release, "archive", lambda _: (b"reviewed archive", {}))
        build = {"resolved": "immutable interpreter", "binary_sha256": "a" * 64}
        self.patch_attr(release, "interpreter", lambda: build)
        self.patch_attr(release, "immutable_worker", lambda _: True)
        p = params()
        fingerprint = release.sha(b"reviewed archive")
        binding = release.compatibility_identity(NEW, fingerprint, build)
        argv = release.compatibility_argv(NEW, fingerprint, release.digest(build))
        output = release.task_output_path(p["compatibility_task_id"])
        output.parent.parent.mkdir(mode=0o700)
        output.parent.mkdir(mode=0o700)
        proof = {"kind": "grabowski.chronik_release_task_observation", "schema_version": 1,
                 "observed_at_unix_ns": 100, "phase": "isolated-compatibility",
                 "result": "passed", "production_acceptance": False,
                 "revision": NEW, "export_sha256": fingerprint, "interpreter": build,
                 "executor_sha256": release.module_sha256(),
                 **{k: "f" * 64 for k in ("capture_sha256", "import_sha256", "get_sha256", "compact_sha256")}}
        output.write_text(release.canonical(proof) + "\n")
        output.chmod(0o600)
        record = {"task_id": p["compatibility_task_id"], "host": "heim-pc", "attempt": 1,
                  "argv_json": release.canonical(argv), "argv_sha256": argv_sha256(argv)}
        launcher = {"operation_identity": binding, "task_output_managed_from_attempt": 1}
        retained = release.retained_observations(record, launcher)
        assert retained["status"] == "captured"
        output.unlink()  # The existing native lifecycle receipt outlives output cleanup.
        out = state / "grabowski/tasks.outcomes"
        out.mkdir(mode=0o700)
        receipt_path = out / (p["compatibility_task_id"] + ".json")
        def persist(observed):
            observation = {"chronik_release_terminal_evidence": observed}
            material = {"schema_version": 2, "kind": "grabowski_task_lifecycle_receipt",
                        "task_id": record["task_id"], "state": "completed", "attempt": 1,
                        "argv_sha256": observed["argv_sha256"], "observation": observation,
                        "observation_sha256": release.digest(observation)}
            fingerprint = release.digest(material)
            receipt_path.write_text(release.canonical({**material, "receipt_sha256": fingerprint}))
            receipt_path.chmod(0o600)
            return params(compatibility_evidence_sha256=fingerprint)
        p = persist(retained)
        assert release.compatibility_binding(p)["proof_sha256"] == release.digest(proof)
        with self.assertRaisesRegex(release.ReleaseError, "receipt not established"):
            release.compatibility_binding(params(compatibility_evidence_sha256="e" * 64))
        fake = [sys.executable, "-c", "pass"]
        p = persist({**retained, "argv": fake, "argv_sha256": argv_sha256(fake)})
        with self.assertRaisesRegex(release.ReleaseError, "fixed approved worker"):
            release.compatibility_binding(p)
        p = persist({**retained, "observations": [{**proof, "production_acceptance": True}]})
        with self.assertRaisesRegex(release.ReleaseError, "result missing"):
            release.compatibility_binding(p)
        p = persist(retained)
        self.patch_attr(release, "interpreter", lambda: {**build, "binary_sha256": "c" * 64})
        with self.assertRaisesRegex(release.ReleaseError, "source/interpreter"):
            release.compatibility_binding(p)


    def test_release_terminal_projection_preserves_partial_actual_output(self):
        tmp_path = self.tmp_path
        from grabowski_command_identity import argv_sha256
        self.patch_attr(release, "STATE", tmp_path)
        image = {"parameters": params(), "grant": {"revision": 5}}
        argv = release.task_argv(image)
        task_id = "f" * 24
        record = {"task_id": task_id, "host": "heim-pc", "attempt": 1,
                  "argv_json": release.canonical(argv), "argv_sha256": argv_sha256(argv)}
        admission = {"kind": "grabowski.chronik_release_admission",
                     "argv_sha256": argv_sha256(argv), "preimage_sha256": release.digest(image)}
        launcher = {"chronik_release_admission": admission, "task_output_managed_from_attempt": 1}
        output = release.task_output_path(task_id)
        output.parent.parent.mkdir(parents=True, mode=0o700)
        output.parent.mkdir(mode=0o700)
        phase = {"kind": "grabowski.chronik_release_task_observation", "schema_version": 1,
                 "observed_at_unix_ns": 100, "phase": "timer-stop-intent"}
        raw = (release.canonical(phase) + "\n{\"phase\":").encode()
        output.write_bytes(raw)
        output.chmod(0o600)
        result = release.retained_observations(record, launcher)
        assert result["status"] == "partial"
        assert result["observations"] == [phase]
        assert result["stdout_sha256"] == release.sha(raw)
        output.unlink()
        assert release.retained_observations(record, launcher)["status"] == "unavailable"


    def test_runtime_file_renamed_into_docs_is_not_compatible(self):
        runtime = {"tools/worker.py": {"sha256": "a" * 64, "executable": False}}
        renamed = {"docs/worker.py": runtime["tools/worker.py"]}
        assert release.runtime_manifest(runtime) != release.runtime_manifest(renamed)
        assert release.runtime_manifest(runtime) == release.runtime_manifest({
            **runtime, "docs/guide.md": {"sha256": "b" * 64}, "AGENTS.md": {"sha256": "c" * 64}})



    def task_api(self, prior=None):
        calls = []
        self.patch_attr(release, "grant", lambda: {"revision": 5})
        self.patch_attr(release, "current", lambda: {"target": "releases/" + OLD})
        self.patch_attr(release, "timer_intent", lambda: {})
        def start(**kw):
            calls.append(kw)
            return {"task": {"task_id": "f" * 24, "state": "running"}}
        stub = SimpleNamespace(
            _task_mutation_lock=nullcontext,
            _normalize_task_operation_identity=lambda identity, **_: {"operation_identity_sha256": release.digest(identity)},
            _latest_task_for_operation_identity=lambda _: prior,
            grabowski_task_status=lambda task_id: {"task_id": task_id, "state": "failed"},
            grabowski_task_start=start,
        )
        self.patch_item(sys.modules, "grabowski_tasks", stub)
        return calls


    def test_native_task_dispatch_persists_exact_preimage_no_second_store(self):
        calls = self.task_api()
        image = {"parameters": params(), "current": {"target": "releases/" + OLD},
                 "units": {"fixture": "real launch input"}}
        self.patch_attr(release, "preimage", lambda _: (image, b"", {}, {}))
        operator = SimpleNamespace(_require_operator_mutation=lambda *a, **k: None)
        result = release.run(operator, params())
        assert result["status"] == "task-dispatched"
        assert result["launch_preimage_sha256"] == release.digest(image)
        assert len(calls) == 1
        call = calls[0]
        assert json.loads(call["argv"][-1]) == image
        assert Path(call["argv"][-3]).name == "grabowski_chronik_outbox_release.py"
        assert call["argv"][-2] == "--apply"
        assert call["_chronik_release_authorized"] is True
        assert call["resource_keys"] == release.keys()
        assert call["resume_policy"] == "never"
        assert call["operation_identity"] == release.identity(params())
        assert call["chronik_bureau_task_id"] == release.BUREAU_TASK


    def admitted_prior(self):
        from grabowski_command_identity import argv_sha256
        image = {"parameters": params(), "grant": {"revision": 5}}
        argv = release.task_argv(image)
        marker = {"schema_version": 1, "kind": "grabowski.chronik_release_admission",
                  "argv_sha256": argv_sha256(argv), "resource_keys": release.keys(),
                  "preimage_sha256": release.digest(image), "grant": image["grant"]}
        return {"task_id": "f" * 24, "host": "heim-pc", "resume_policy": "never",
                "argv_json": release.canonical(argv), "argv_sha256": argv_sha256(argv),
                "resource_keys_json": release.canonical(release.keys()),
                "launcher_json": release.canonical({"chronik_release_admission": marker})}


    def test_native_existing_failed_task_is_read_back_not_reexecuted(self):
        calls = self.task_api(prior=self.admitted_prior())
        self.patch_attr(release, "preimage", lambda _: self.fail("unexpected new preflight"))
        operator = SimpleNamespace(_require_operator_mutation=lambda *a, **k: None)
        assert release.run(operator, params())["status"] == "existing-task"
        assert calls == []


    def test_taskstore_gate_precedes_lookup_and_lock(self):
        calls = self.task_api()
        stub = sys.modules["grabowski_tasks"]
        self.patch_attr(stub, "_task_mutation_lock", lambda: self.fail("unauthorized TaskStore lock"))
        self.patch_attr(stub, "_latest_task_for_operation_identity",
                        lambda _: self.fail("unauthorized TaskStore lookup"))
        def gate(capability, **kwargs):
            if capability == "durable_job":
                raise PermissionError("fixture durable job denied")
        with self.assertRaisesRegex(PermissionError, "durable job denied"):
            release.run(SimpleNamespace(_require_operator_mutation=gate), params())
        assert calls == []


    def test_unadmitted_identity_match_is_not_reused_or_dispatched(self):
        calls = self.task_api(prior={"task_id": "f" * 24, "launcher_json": "{}"})
        stub = sys.modules["grabowski_tasks"]
        self.patch_attr(stub, "grabowski_task_status", lambda _: self.fail("unadmitted status refresh"))
        operator = SimpleNamespace(_require_operator_mutation=lambda *a, **k: None)
        with self.assertRaisesRegex(release.ReleaseError, "without native release admission"):
            release.run(operator, params())
        assert calls == []


    def test_identity_claim_between_preflight_and_dispatch_is_reconciled(self):
        calls = self.task_api()
        stub = sys.modules["grabowski_tasks"]
        observations = iter([None, {"task_id": "f" * 24, "launcher_json": "{}"}])
        self.patch_attr(stub, "_latest_task_for_operation_identity", lambda _: next(observations))
        self.patch_attr(release, "preimage", lambda _: ({"parameters": params()}, b"", {}, {}))
        operator = SimpleNamespace(_require_operator_mutation=lambda *a, **k: None)
        with self.assertRaisesRegex(release.ReleaseError, "without native release admission"):
            release.run(operator, params())
        assert calls == []


    def test_no_change_does_not_launch_or_redeploy(self):
        calls = self.task_api()
        self.patch_attr(release, "current", lambda: {"target": "releases/" + NEW})
        self.patch_attr(release, "preimage", lambda _: self.fail("unexpected staging preflight"))
        operator = SimpleNamespace(_require_operator_mutation=lambda *a, **k: None)
        assert release.run(operator, params(expected_current=NEW))["status"] == "no-change"
        assert not calls


    def test_worker_rejects_non_native_cgroup(self):
        original = Path.read_text
        def read_text(path, *a, **kw):
            if str(path) == "/proc/self/cgroup":
                return "0::/user.slice/user-1000.slice/other.service\n"
            return original(path, *a, **kw)
        self.patch_attr(Path, "read_text", read_text)
        with self.assertRaisesRegex(release.ReleaseError, "native systemd-user"):
            release.task_binding({"parameters": params()})


    def test_verified_release_file_inventory(self):
        tmp_path = self.tmp_path
        p = tmp_path / "release"
        p.mkdir()
        f = p / "file"
        f.write_bytes(b"fixture")
        manifest = {"file": {"sha256": hashlib.sha256(b"fixture").hexdigest(), "executable": False}}
        release.verify_export(p, manifest, exact=True)
        (p / "unexpected").write_text("extra")
        with self.assertRaisesRegex(release.ReleaseError, "inventory"):
            release.verify_export(p, manifest, exact=True)
        f.unlink()
        f.symlink_to(p / "unexpected")
        with self.assertRaisesRegex(release.ReleaseError, "symlink"):
            release.verify_export(p, manifest)


    def release_root(self):
        tmp_path = self.tmp_path
        root = tmp_path / "chronik"
        (root / "releases" / OLD).mkdir(parents=True)
        (root / "releases" / NEW).mkdir()
        (root / "current").symlink_to("releases/" + OLD)
        self.patch_attr(release, "ROOT", root)
        return root


    def test_worker_requires_server_admission_even_with_exact_argv_and_leases(self):
        tmp_path = self.tmp_path
        from grabowski_command_identity import argv_sha256
        state = tmp_path / "state"
        (state / "grabowski").mkdir(parents=True)
        self.patch_attr(release, "STATE", state)
        grant = {"revision": 5, "grant_sha256": "b" * 64}
        self.patch_attr(release, "grant", lambda: grant)
        task_id = "f" * 24
        unit = "grabowski-task-" + task_id + "-a1.service"
        image = {"parameters": params(), "grant": grant}
        argv = release.task_argv(image)
        original = Path.read_text
        def read_text(path, *a, **kw):
            if str(path) == "/proc/self/cgroup":
                return "0::/user.slice/" + unit + "\n"
            return original(path, *a, **kw)
        self.patch_attr(Path, "read_text", read_text)
        launcher = {"task_output_managed_from_attempt": 1, "operation_identity": release.identity(params())}
        database = state / "grabowski/tasks.sqlite3"
        row = {"task_id": task_id, "host": "heim-pc", "unit": unit, "authoritative_unit": unit,
               "attempt": 1, "state": "running", "resume_policy": "never",
               "argv_json": release.canonical(argv), "argv_sha256": argv_sha256(argv),
               "execution_backend": "systemd-user", "systemd_scope": "user", "cwd": str(release.HOME),
               "launcher_json": release.canonical(launcher), "lease_owner_id": "task:" + task_id,
               "resource_keys_json": release.canonical(release.keys())}
        with sqlite3.connect(database) as c:
            c.execute("CREATE TABLE tasks(" + ",".join(row) + ")")
            c.execute("INSERT INTO tasks VALUES(" + ",".join("?" for _ in row) + ")", tuple(row.values()))
        with sqlite3.connect(state / "grabowski/resources.sqlite3") as c:
            c.execute("CREATE TABLE leases(resource_key,owner_id,acquired_at_unix,updated_at_unix,expires_at_unix,metadata_sha256)")
            c.executemany("INSERT INTO leases VALUES(?,?,?,?,?,?)", [
                (key, "task:" + task_id, 1, 1, 9999999999, "a" * 64) for key in release.keys()])
        with self.assertRaisesRegex(release.ReleaseError, "server-owned"):
            release.task_binding(image)
        marker = release.admission_for_task(argv, host="heim-pc", cwd=str(release.HOME),
            resource_keys=release.keys(), resume_policy="never", operation_identity=release.identity(params()))
        with sqlite3.connect(database) as c:
            c.execute("UPDATE tasks SET launcher_json=?", (release.canonical({**launcher, "chronik_release_admission": marker}),))
        assert release.task_binding(image)["admission"] == marker


    def writer_fence(self):
        tmp_path = self.tmp_path
        state = tmp_path / "state"
        folder = state / "grabowski/chronik-outbox"
        folder.mkdir(parents=True)
        lock = folder / ".writer-compaction.lock"
        lock.touch(mode=0o600)
        self.patch_attr(release, "STATE", state)
        return lock, release.lock_identity()


    def test_link_cas_and_original_release_preserved(self):
        tmp_path = self.tmp_path
        root = self.release_root()
        lock, identity = self.writer_fence()
        self.patch_attr(release, "emit", lambda *a, **k: None)
        fd = release.lock_fd(identity)
        try:
            # All cooperating writers use this existing writer fence.
            other = os.open(lock, os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(other)
            before = release.current()
            attempt = {}
            after = release.replace_current(before, "releases/" + NEW, "f" * 24, attempt,
                fd=fd, fence=identity, phase="activate", guard=lambda: None)
            assert after["target"] == "releases/" + NEW
            assert release.link_identity(after) == attempt["candidate"]
            assert (root / "releases" / OLD).is_dir()
            with self.assertRaisesRegex(release.ReleaseError, "preimage changed"):
                release.replace_current(before, "releases/" + OLD, "f" * 24, {},
                    fd=fd, fence=identity, phase="rollback", guard=lambda: None)
            assert release.current() == after
        finally:
            os.close(fd)


    def test_foreign_preimage_between_compare_and_exchange_is_not_lost(self):
        tmp_path = self.tmp_path
        root = self.release_root()
        _, identity = self.writer_fence()
        self.patch_attr(release, "emit", lambda *a, **k: None)
        before = release.current()
        original = release.rename_linux
        foreign = "releases/" + "3" * 40
        (root / foreign).mkdir()
        changes = []
        def race(src, dst, flags):
            if not changes:
                other = root / "foreign-temp"
                other.symlink_to(foreign)
                os.replace(other, dst)
                changes.append(release.entry_identity(dst))
            original(src, dst, flags)
        self.patch_attr(release, "rename_linux", race)
        fd = release.lock_fd(identity)
        try:
            with self.assertRaisesRegex(release.ReleaseError, "foreign current"):
                release.replace_current(before, "releases/" + NEW, "f" * 24, {},
                    fd=fd, fence=identity, phase="activate", guard=lambda: None)
            assert release.current()["target"] == foreign
            assert release.entry_identity(root / "current") == changes[0]
            assert (root / "releases" / OLD).is_dir()
        finally:
            os.close(fd)


    def test_existing_managed_stdout_is_acknowledged_not_replaced(self):
        tmp_path = self.tmp_path
        state = tmp_path / "state"
        self.patch_attr(release, "STATE", state)
        path = release.task_output_path("f" * 24)
        path.parent.parent.mkdir(parents=True, mode=0o700)
        path.parent.mkdir(mode=0o700)
        payload = b'{"phase":"before-switch"}\n'
        path.write_bytes(payload)
        path.chmod(0o600)
        identity = release.entry_identity(path)
        release.sync_observation("f" * 24, payload)
        assert release.entry_identity(path) == identity
        assert path.read_bytes() == payload


    def test_native_staging_publishes_only_complete_owned_directory(self):
        tmp_path = self.tmp_path
        root = self.release_root()
        (root / "releases" / NEW).rmdir()
        self.patch_attr(release, "emit", lambda *a, **k: None)
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            item = tarfile.TarInfo("file")
            item.size = 3
            item.mode = 0o644
            tar.addfile(item, io.BytesIO(b"abc"))
        manifest = {"file": {"sha256": release.sha(b"abc"), "executable": False}}
        image = {"parameters": params(), "current": release.current()}
        target = release.stage(image, raw.getvalue(), manifest, "f" * 24)
        assert (target / "file").read_bytes() == b"abc"
        assert not (root / "releases" / (".stage-" + "f" * 24)).exists()
        with self.assertRaisesRegex(release.ReleaseError, "already present"):
            release.stage(image, raw.getvalue(), manifest, "f" * 24)


    def mock_transaction(self, *, ledger_drift=False, restore_failure=False, switch_failure=False):
        tmp_path = self.tmp_path
        root = self.release_root()
        _, fence = self.writer_fence()
        original_link = release.current()
        intent = {u: {"ActiveState": "active", "UnitFileState": "enabled"} for u in release.TIMERS}
        image = {"parameters": params(), "current": original_link, "units": {"hash": "same"},
                 "timer_intent": intent, "interpreter": "same", "writer_lock": fence}
        events = []
        binding = {"task_id": "f" * 24, "leases": []}
        self.patch_attr(release, "task_binding", lambda _: binding)
        self.patch_attr(release, "preimage", lambda _: (image, b"archive", {}, {}))
        self.patch_attr(release, "stage", lambda *_: root / "releases" / NEW)
        def verify(path, *a, **kw):
            if switch_failure and path == root / "releases" / NEW:
                raise release.ReleaseError("fixture new file drift")
        self.patch_attr(release, "verify_export", verify)
        self.patch_attr(release, "unit_hashes", lambda: image["units"])
        self.patch_attr(release, "interpreter", lambda: image["interpreter"])
        self.patch_attr(release, "timer_intent", lambda: intent)
        def pause(image, stopped, task_id):
            events.append("pause")
            stopped.update(intent)
        self.patch_attr(release, "pause_timers", pause)
        def restore(image, stopped, exposure, task_id):
            events.append("restore")
            exposure["possible"] = True
            if restore_failure:
                raise release.ReleaseError("fixture partial timer start")
        self.patch_attr(release, "restore_timers", restore)
        self.patch_attr(release, "verify_quiescent", lambda *args: binding)
        self.patch_attr(release, "gh", lambda _: {"protected": True, "commit": {"sha": NEW}})
        self.patch_attr(release, "emit", lambda phase, **kw: events.append(phase))
        reads = []
        def ledger():
            reads.append(1)
            return {"digest": "drift" if ledger_drift and len(reads) > 1 else "same"}
        self.patch_attr(release, "ledgers", ledger)
        return root, image, events


    def test_native_transaction_observes_before_and_after_without_deployment(self):
        tmp_path = self.tmp_path
        root, image, events = self.mock_transaction()
        release.apply(image)
        assert release.current()["target"] == "releases/" + NEW
        assert events == ["preflight", "pause", "before-switch", "link-exchange-intent",
                          "link-exchanged", "switch-verified", "restore", "activated"]
        assert (root / "releases" / OLD).is_dir()


    def test_ledger_drift_requires_reconciliation_no_automatic_rollback(self):
        tmp_path = self.tmp_path
        _, image, events = self.mock_transaction(ledger_drift=True)
        with self.assertRaisesRegex(release.ReleaseError, "ledger changed"):
            release.apply(image)
        assert release.current()["target"] == "releases/" + NEW
        assert "reconcile-required" in events and "rollback" not in events
        assert "activated" not in events


    def test_pre_exposure_file_failure_rolls_back_exact_link(self):
        tmp_path = self.tmp_path
        _, image, events = self.mock_transaction(switch_failure=True)
        with self.assertRaisesRegex(release.ReleaseError, "new file drift"):
            release.apply(image)
        assert release.current()["target"] == "releases/" + OLD
        assert "rollback" in events and events[-1] == "restore"
        assert "activated" not in events


    def test_partial_timer_start_never_rolls_back_or_repeats(self):
        tmp_path = self.tmp_path
        _, image, events = self.mock_transaction(restore_failure=True)
        with self.assertRaisesRegex(release.ReleaseError, "partial timer start"):
            release.apply(image)
        assert release.current()["target"] == "releases/" + NEW
        assert events.count("pause") == 1 and events.count("restore") == 1
        assert "reconcile-required" in events and "rollback" not in events
        assert "activated" not in events


    def test_only_confirmed_owned_timer_generation_can_be_restored(self):
        name = release.TIMERS[0]
        inactive = {"ActiveState": "inactive", "UnitFileState": "enabled",
                    "InactiveEnterTimestampMonotonic": "100"}
        active = {**inactive, "ActiveState": "active"}
        image = {"timer_intent": {name: active, release.TIMERS[1]: inactive}, "units": {}}
        stopped = {name: inactive}
        self.patch_attr(release, "task_binding", lambda _: {"task_id": "f" * 24})
        self.patch_attr(release, "unit_hashes", lambda: {})
        self.patch_attr(release, "pending_jobs", lambda: [])
        self.patch_attr(release, "timer_intent", lambda: {
            name: {**inactive, "InactiveEnterTimestampMonotonic": "101"}, release.TIMERS[1]: inactive})
        self.patch_attr(release, "command", lambda *a, **k: self.fail("foreign timer started"))
        with self.assertRaisesRegex(release.ReleaseError, "generation changed"):
            release.restore_timers(image, stopped, {"possible": False}, "f" * 24)

    def timer_fixture(self):
        name = release.TIMERS[0]
        active = {"ActiveState": "active", "UnitFileState": "enabled",
                  "ActiveEnterTimestampMonotonic": "40", "InactiveEnterTimestampMonotonic": "20"}
        inactive = {**active, "ActiveState": "inactive", "InactiveEnterTimestampMonotonic": "105"}
        image = {"units": {}, "timer_intent": {name: active}}
        self.patch_attr(release, "task_binding", lambda _: {"task_id": "f" * 24})
        self.patch_attr(release, "unit_hashes", lambda: {})
        self.patch_attr(release, "pending_jobs", lambda: [])
        return name, active, inactive, image


    def test_timer_drift_while_durable_stop_intent_waits_does_not_dispatch(self):
        name, active, inactive, image = self.timer_fixture()
        observed = {name: active}
        self.patch_attr(release, "timer_intent", lambda: observed)
        self.patch_attr(release, "emit", lambda *a, **k: observed.update({name: inactive}))
        self.patch_attr(release.subprocess, "run", lambda *a, **k: self.fail("foreign timer stop"))
        with self.assertRaisesRegex(release.ReleaseError, "after durable intent"):
            release.timer_effect(image, name, "stop", active, "f" * 24)


    def test_timer_start_drift_while_durable_intent_waits_does_not_dispatch(self):
        name, active, inactive, image = self.timer_fixture()
        observed = {name: inactive}
        self.patch_attr(release, "timer_intent", lambda: observed)
        self.patch_attr(release, "emit", lambda *a, **k: observed.update({name: active}))
        self.patch_attr(release.subprocess, "run", lambda *a, **k: self.fail("foreign timer start"))
        exposure = {"possible": False}
        with self.assertRaisesRegex(release.ReleaseError, "after durable intent"):
            release.timer_effect(image, name, "start", inactive, "f" * 24, exposure)
        assert not exposure["possible"]


    def test_native_timer_job_and_new_generation_are_bound(self):
        name, active, inactive, image = self.timer_fixture()
        observed = {name: active}
        self.patch_attr(release, "timer_intent", lambda: observed)
        self.patch_attr(release, "emit", lambda *a, **k: None)
        clock = iter([100000, 110000])
        self.patch_attr(release.time, "monotonic_ns", lambda: next(clock))
        def run(argv, **kwargs):
            assert argv[-2:] == ["stop", name]
            assert "--show-transaction" in argv and "--job-mode=fail" in argv
            observed[name] = inactive
            return SimpleNamespace(returncode=0, stdout=b"", stderr=(
                "Enqueued anchor job 17 " + name + "/stop.\n").encode())
        self.patch_attr(release.subprocess, "run", run)
        after, job = release.timer_effect(image, name, "stop", active, "f" * 24)
        assert after == inactive and job["job_id"] == 17
        assert job["dispatch_monotonic_us"] == 100 and job["readback_monotonic_us"] == 110


    def test_successful_noop_stop_cannot_claim_foreign_inactive_generation(self):
        name, active, inactive, image = self.timer_fixture()
        observed = {name: active}
        self.patch_attr(release, "timer_intent", lambda: observed)
        self.patch_attr(release, "emit", lambda *a, **k: None)
        clock = iter([100000, 110000])
        self.patch_attr(release.time, "monotonic_ns", lambda: next(clock))
        def run(argv, **kwargs):
            observed[name] = {**inactive, "InactiveEnterTimestampMonotonic": "90"}
            return SimpleNamespace(returncode=0, stdout=b"", stderr=(
                "Enqueued anchor job 17 " + name + "/stop.\n").encode())
        self.patch_attr(release.subprocess, "run", run)
        with self.assertRaisesRegex(release.ReleaseError, "not attributable"):
            release.timer_effect(image, name, "stop", active, "f" * 24)


REAL_CONVERGE_ALERT = release.converge_alert
REAL_ENSURE_SOURCE = release.ensure_source


class FakeTasks:
    TASK_STATE_PROJECTIONS = {
        "active": ("launching", "running"),
        "attention": ("interrupted", "outcome_unknown", "failed", "timed_out", "signalled"),
        "terminal": ("completed", "failed", "cancelled", "timed_out", "signalled"),
    }

    def __init__(self, prior=None, started_id="c" * 24, cancelled=None, release_prior=None):
        self.prior = prior
        self.started = []
        self.started_id = started_id
        # identity sha256 -> (task_id, created_at_unix) of a cancelled task
        self.cancelled = cancelled or {}
        self.release_prior = release_prior
        self.compat_sha = None

    def _database_connection(self):
        fake = self

        class Connection:
            def execute(self, sql, args):
                assert "state='cancelled'" in sql
                return SimpleNamespace(fetchone=lambda: fake.cancelled.get(args[0]))

        return nullcontext(Connection())

    def _normalize_task_operation_identity(self, identity, cwd):
        assert cwd == str(release.HOME)
        return {"operation_identity_sha256": release.digest(identity)}

    def _latest_task_for_operation_identity(self, sha256):
        if self.compat_sha is None:
            self.compat_sha = sha256
            return self.prior
        return self.prior if sha256 == self.compat_sha else self.release_prior

    def grabowski_task_start(self, **kwargs):
        self.started.append(kwargs)
        return {"task": {"task_id": self.started_id, "state": "launching"}}


class ChronikConvergeTests(unittest.TestCase):
    def setUp(self):
        self.operator = SimpleNamespace(gates=[])
        self.operator._require_operator_mutation = lambda kind, **kw: self.operator.gates.append(kind)
        self.alerts = []
        self.runs = []
        for name, value in {
            "grant": lambda: {"grant_sha256": release.GRANT_SHA256},
            "command": lambda *argv, **kw: b"heim-pc\n",
            "current": lambda: {"target": "releases/" + OLD},
            "protected_main": lambda: NEW,
            "held_leases": lambda: [],
            "ensure_source": lambda target, fetch, gate=None: None,
            "source": lambda p: {"target": p["target_revision"]},
            "archive": lambda revision: (b"export-" + revision.encode(), {}),
            "interpreter": lambda: {"binary_sha256": "f" * 64},
            "compatibility_binding": lambda p: {"task_id": p["compatibility_task_id"]},
            "converge_alert": lambda status, target, task_id: self.alerts.append(
                (status, target, task_id)) or True,
            "run": lambda operator, p: self.runs.append(p) or {
                "status": "task-dispatched", "task": {"task_id": "d" * 24}},
        }.items():
            patcher = patch.object(release, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tick(self, tasks, **kw):
        with patch.dict(sys.modules, {"grabowski_tasks": tasks}):
            return release.converge(self.operator, None, **kw)

    def completed(self, **changes):
        return {"task_id": "b" * 24, "state": "completed", "created_at_unix": 100,
                "lifecycle_receipt_sha256": "a" * 64, **changes}

    def test_plan_is_parameterless(self):
        plan = release.converge_plan(None)
        assert plan["operation"] == release.CONVERGE_OPERATION
        assert plan["parameter_names"] == []
        assert release.converge_plan({})["operation"] == release.CONVERGE_OPERATION
        with self.assertRaises(release.ReleaseError):
            release.converge_plan({"target_revision": NEW})

    def test_equal_main_and_current_is_no_change_without_tasks(self):
        self.patch_current(NEW)
        tasks = FakeTasks()
        out = self.tick(tasks)
        assert out["status"] == "no-change"
        assert tasks.started == [] and self.runs == [] and self.alerts == []
        assert "durable_job" not in self.operator.gates

    def patch_current(self, revision):
        patcher = patch.object(release, "current", lambda: {"target": "releases/" + revision})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_missing_compatibility_task_is_dispatched_with_native_identity(self):
        tasks = FakeTasks()
        out = self.tick(tasks)
        assert out["status"] == "compatibility-dispatched" and out["task_id"] == "c" * 24
        (call,) = tasks.started
        export = release.sha(b"export-" + NEW.encode())
        build = {"binary_sha256": "f" * 64}
        assert call["argv"] == release.compatibility_argv(NEW, export, release.digest(build))
        assert call["operation_identity"] == release.compatibility_identity(NEW, export, build)
        assert call["resume_policy"] == "never" and call["resource_keys"] == []
        assert call["host"] == "heim-pc" and call["cwd"] == str(release.HOME)
        assert self.runs == [] and "durable_job" in self.operator.gates

    def test_active_compatibility_task_is_pending(self):
        tasks = FakeTasks(self.completed(state="running"))
        out = self.tick(tasks)
        assert out["status"] == "compatibility-pending"
        assert tasks.started == [] and self.runs == []

    def test_failed_compatibility_is_not_retried_and_alerts_once_per_identity(self):
        tasks = FakeTasks(self.completed(state="failed"))
        out = self.tick(tasks)
        assert out["status"] == "compatibility-failed" and out["alert_enqueued"] is True
        assert tasks.started == [] and self.runs == []
        assert self.alerts == [("compatibility-failed", NEW, "b" * 24)]

    def test_completed_compatibility_calls_existing_run_with_exact_parameters(self):
        out = self.tick(FakeTasks(self.completed()))
        assert out["status"] == "release-dispatched" and out["task_id"] == "d" * 24
        assert self.runs == [{"expected_current": OLD, "target_revision": NEW,
                              "compatible_revision": NEW,
                              "compatibility_evidence_sha256": "a" * 64,
                              "compatibility_task_id": "b" * 24}]

    def test_existing_release_task_states(self):
        for state, expected in (("running", "existing-task"), ("failed", "release-failed")):
            with self.subTest(state=state):
                self.alerts.clear()
                with patch.object(release, "run", lambda operator, p: {
                        "status": "existing-task", "task": {"task_id": "e" * 24, "state": state}}):
                    out = self.tick(FakeTasks(self.completed()))
                assert out["status"] == expected
                assert bool(self.alerts) is (expected == "release-failed")

    def test_release_precondition_failure_is_blocked_and_alerted(self):
        def blocked(operator, p):
            raise release.ReleaseError("unexpected candidate directory; reconcile without overwriting")
        with patch.object(release, "run", blocked):
            out = self.tick(FakeTasks(self.completed()))
        assert out["status"] == "release-blocked" and self.alerts

    def test_stale_compatibility_evidence_dispatches_new_test(self):
        def stale(p):
            raise release.ReleaseError("native actual compatibility result missing or drifted")
        with patch.object(release, "compatibility_binding", stale):
            same = FakeTasks(self.completed(argv_json=json.dumps(
                ["py", "-I", "-B", str(Path(release.__file__).resolve()), "--compatibility"])))
            out = self.tick(same)
            assert out["status"] == "compatibility-failed" and same.started == []
            assert out["reason_code"] == "compatibility_evidence_invalid"
            tasks = FakeTasks(self.completed())
            out = self.tick(tasks)
            assert out["status"] == "compatibility-dispatched" and out["reason"] == "stale-evidence"
            assert len(tasks.started) == 1 and self.runs == []
            reused = FakeTasks(self.completed(), started_id="b" * 24)
            out = self.tick(reused)
            assert out["status"] == "deferred"
            assert out["reason_code"] == "compatibility_reuse_window"

    def test_busy_dirty_or_unready_source_defers_without_effect(self):
        def dirty(target, fetch, gate=None):
            raise release.Deferred("source_dirty")
        def unready(p):
            raise release.ReleaseError("present required check is not successful")
        cases = (
            ("held_leases", lambda: ["repo:/home/alex/repos/chronik"], "resources_busy"),
            ("ensure_source", dirty, "source_dirty"),
            ("source", unready, "source_not_ready"),
        )
        for name, value, code in cases:
            with self.subTest(code=code), patch.object(release, name, value):
                tasks = FakeTasks()
                out = self.tick(tasks)
                assert out["status"] == "deferred" and out["reason_code"] == code
                assert tasks.started == [] and self.runs == [] and self.alerts == []

    def test_dry_run_never_fetches_starts_or_releases(self):
        fetches = []
        with patch.object(release, "ensure_source", lambda target, fetch, gate=None: fetches.append(fetch)):
            tasks = FakeTasks()
            assert self.tick(tasks, dry_run=True)["status"] == "compatibility-dispatched"
            assert tasks.started == [] and fetches == [False]
            out = self.tick(FakeTasks(self.completed()), dry_run=True)
            assert out["status"] == "release-dispatched" and out["would_start"] is True
            failed = self.tick(FakeTasks(self.completed(state="failed")), dry_run=True)
            assert failed["status"] == "compatibility-failed" and failed["alert_enqueued"] is False
        assert self.runs == [] and self.alerts == []

    def test_ensure_source_fetches_only_remote_tracking_refs_after_repo_gate(self):
        calls, gates = [], []
        present = {NEW: False, "3" * 40: False}
        squash = [{"number": 7, "merge_commit_sha": NEW, "merged_at": "x",
                   "base": {"ref": "main"},
                   "head": {"sha": "3" * 40, "repo": {"full_name": "heimgewebe/chronik"}}},
                  {"number": 8, "merge_commit_sha": "4" * 40, "merged_at": "x",
                   "base": {"ref": "main"},
                   "head": {"sha": "5" * 40, "repo": {"full_name": "heimgewebe/chronik"}}}]
        def fetch(*argv, **kw):
            calls.append(argv)
            present.update({NEW: True, "3" * 40: True})
            return b""
        with (
            patch.object(release, "git", lambda *argv: b""),
            patch.object(release, "gh", lambda path: squash),
            patch.object(release, "has_commit", lambda revision: present.get(revision, True)),
            patch.object(release, "command", fetch),
        ):
            REAL_ENSURE_SOURCE(NEW, fetch=True, gate=lambda: gates.append("repo"))
        assert gates == ["repo"]
        prefix = ("git", "-C", str(release.REPO), "fetch", "--quiet", "--no-tags", "origin")
        assert calls == [prefix + ("+refs/heads/main:refs/remotes/origin/main",),
                         prefix + ("+refs/pull/7/head:refs/remotes/origin/pr/7",)]
        # Present refs: no gate, no fetch.
        calls.clear(); gates.clear()
        with (
            patch.object(release, "git", lambda *argv: b""),
            patch.object(release, "gh", lambda path: squash),
            patch.object(release, "has_commit", lambda revision: True),
            patch.object(release, "command", fetch),
        ):
            REAL_ENSURE_SOURCE(NEW, fetch=True, gate=lambda: gates.append("repo"))
        assert calls == [] and gates == []
        def blocked():
            raise PermissionError("repository blockade")
        with (
            patch.object(release, "git", lambda *argv: b""),
            patch.object(release, "gh", lambda path: []),
            patch.object(release, "has_commit", lambda revision: False),
            patch.object(release, "command", fetch),
            self.assertRaises(release.Deferred) as raised,
        ):
            REAL_ENSURE_SOURCE(NEW, fetch=True, gate=blocked)
        assert raised.exception.reason_code == "repository_blocked" and calls == []
        with (
            patch.object(release, "git", lambda *argv: b" M dirty\n"),
            self.assertRaises(release.Deferred),
        ):
            REAL_ENSURE_SOURCE(NEW, fetch=True)
        with (
            patch.object(release, "git", lambda *argv: b""),
            patch.object(release, "gh", lambda path: []),
            patch.object(release, "has_commit", lambda revision: False),
            self.assertRaises(release.Deferred) as raised,
        ):
            REAL_ENSURE_SOURCE(NEW, fetch=False)
        assert raised.exception.reason_code == "source_fetch_required"

    def test_cancelled_tasks_stop_automatic_restart_until_main_changes(self):
        export = release.sha(b"export-" + NEW.encode())
        compat = release.digest(release.compatibility_identity(
            NEW, export, {"binary_sha256": "f" * 64}))
        tasks = FakeTasks(cancelled={compat: ("9" * 24, 50)})
        out = self.tick(tasks)
        assert out["status"] == "deferred" and out["reason_code"] == "compatibility_cancelled"
        assert tasks.started == []
        # A cancellation older than a later completed re-test is not a stop.
        def stale(p):
            raise release.ReleaseError("drift")
        with patch.object(release, "compatibility_binding", stale):
            older = FakeTasks(self.completed(created_at_unix=100), cancelled={compat: ("9" * 24, 50)})
            assert self.tick(older)["status"] == "compatibility-dispatched"
            newer = FakeTasks(self.completed(created_at_unix=100), cancelled={compat: ("9" * 24, 150)})
            assert self.tick(newer)["reason_code"] == "compatibility_cancelled"
        params_ = {"expected_current": OLD, "target_revision": NEW}
        rel = release.digest(release.identity({**params_, "compatible_revision": NEW,
                                               "compatibility_evidence_sha256": "a" * 64,
                                               "compatibility_task_id": "b" * 24}))
        out = self.tick(FakeTasks(self.completed(), cancelled={rel: ("8" * 24, 300)}))
        assert out["status"] == "deferred" and out["reason_code"] == "release_cancelled"
        assert self.runs == []

    def test_alert_uses_existing_outbox_with_deterministic_dedup(self):
        calls = []
        fake = SimpleNamespace(enqueue_and_schedule=lambda **kw: calls.append(kw))
        with patch.dict(sys.modules, {"grabowski_alert_outbox": fake}):
            assert REAL_CONVERGE_ALERT("compatibility-failed", NEW, "b" * 24) is True
        (call,) = calls
        assert call["producer"] == "chronik-release" and call["event_class"] == "blocked_operation"
        assert call["deduplication_key"] == "compatibility-failed:" + NEW + ":" + "b" * 24
        broken = SimpleNamespace(enqueue_and_schedule=lambda **kw: 1 / 0)
        with patch.dict(sys.modules, {"grabowski_alert_outbox": broken}):
            assert REAL_CONVERGE_ALERT("release-failed", NEW, None) is False
