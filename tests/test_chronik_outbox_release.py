from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace

import pytest

import grabowski_chronik_outbox_release as release


OLD = "1" * 40
NEW = "2" * 40


def params(**changes):
    return {"expected_current": OLD, "target_revision": NEW,
            "compatible_revision": NEW, "compatibility_evidence_sha256": "a" * 64,
            "compatibility_task_id": "b" * 24, **changes}


def test_plan_has_fixed_scope_no_caller_executable():
    p = release.plan(params())
    assert p["operation"] == release.OPERATION
    assert len(p["resource_keys"]) == 7
    assert "path:/home/alex/.local/lib/chronik/current" in p["resource_keys"]
    for change in ({"argv": ["sh"]}, {"target_revision": "main"}, {"expected_current": "../other"}):
        with pytest.raises(release.ReleaseError):
            release.plan(params(**change))
    assert release.identity(params()) == release.identity(params(compatibility_evidence_sha256="b" * 64))


def test_present_failed_main_check_cannot_fallback(monkeypatch):
    def gh(_):
        return {"total_count": 1, "check_runs": [{"name": "required-present", "head_sha": NEW,
                "id": 8, "status": "completed", "conclusion": "failure", "app": {"id": 2}}]}
    monkeypatch.setattr(release, "gh", gh)
    with pytest.raises(release.ReleaseError, match="present required check"):
        release.required_checks(NEW, [("absent", None), ("required-present", 2)])


def test_missing_check_vs_incomplete_inventory(monkeypatch):
    monkeypatch.setattr(release, "gh", lambda _: {"total_count": 0, "check_runs": []})
    assert release.required_checks(NEW, [("aggregate", None)]) is None
    monkeypatch.setattr(release, "gh", lambda _: {"total_count": 1, "check_runs": []})
    with pytest.raises(release.ReleaseError, match="incomplete"):
        release.required_checks(NEW, [("aggregate", None)])


def test_required_checks_latest_exact_head_and_app(monkeypatch):
    def check(i, head, app, result):
        return {"name": "ci", "id": i, "head_sha": head, "app": {"id": app},
                "status": "completed", "conclusion": result}
    items = [check(1, NEW, 2, "failure"), check(2, NEW, 2, "success"),
             check(3, OLD, 2, "failure"), check(4, NEW, 3, "failure")]
    monkeypatch.setattr(release, "gh", lambda _: {"total_count": len(items), "check_runs": items})
    assert release.required_checks(NEW, [("ci", 2)]) == [
        {"context": "ci", "id": 2, "head": NEW, "app_id": 2, "conclusion": "success"}]


def test_grant_readback_is_current_and_revocable(tmp_path, monkeypatch):
    state = tmp_path / "state"
    (state / "bureau").mkdir(parents=True)
    monkeypatch.setattr(release, "STATE", state)
    grant = {"scope": "exact owner-delegated fixture", "revocable": True}
    spec = {"metadata": {"rollout_authority_contract": grant}}
    monkeypatch.setattr(release, "GRANT_SHA256", release.digest(grant))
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
    with pytest.raises(release.ReleaseError, match="changed or revoked"):
        release.grant()


def test_compatibility_requires_existing_source_and_interpreter_bound_task(tmp_path, monkeypatch):
    state = tmp_path / "state"
    (state / "grabowski").mkdir(parents=True)
    monkeypatch.setattr(release, "STATE", state)
    monkeypatch.setattr(release, "archive", lambda _: (b"reviewed archive", {}))
    monkeypatch.setattr(release, "interpreter", lambda: "existing interpreter")
    p = params()
    binding = {"purpose": "chronik-outbox-compatibility", "repository_head": NEW,
               "source_fingerprint_sha256": release.sha(b"reviewed archive"),
               "scope_sha256": release.digest({"interpreter": "existing interpreter",
                   "scope": "chronik-outbox-local-runtime"})}
    with sqlite3.connect(state / "grabowski/tasks.sqlite3") as c:
        c.execute("CREATE TABLE tasks(task_id,host,state,argv_sha256,launcher_json,"
                  "terminalization_sha256,lifecycle_receipt_sha256)")
        c.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?)", (
            p["compatibility_task_id"], "heim-pc", "completed", "c" * 64,
            release.canonical({"operation_identity": binding}), "d" * 64,
            p["compatibility_evidence_sha256"]))
    assert release.compatibility_binding(p)["task_id"] == p["compatibility_task_id"]
    with pytest.raises(release.ReleaseError, match="receipt not established"):
        release.compatibility_binding(params(compatibility_evidence_sha256="e" * 64))
    monkeypatch.setattr(release, "interpreter", lambda: "different interpreter")
    with pytest.raises(release.ReleaseError, match="source/interpreter"):
        release.compatibility_binding(p)


def task_api(monkeypatch, prior=None):
    calls = []
    def start(**kw):
        calls.append(kw)
        return {"task": {"task_id": "f" * 24, "state": "running"}}
    stub = SimpleNamespace(
        _normalize_task_operation_identity=lambda identity, **_: {"operation_identity_sha256": release.digest(identity)},
        _latest_task_for_operation_identity=lambda _: prior,
        grabowski_task_status=lambda task_id: {"task_id": task_id, "state": "failed"},
        grabowski_task_start=start,
    )
    monkeypatch.setitem(sys.modules, "grabowski_tasks", stub)
    return calls


def test_native_task_dispatch_persists_exact_preimage_no_second_store(monkeypatch):
    calls = task_api(monkeypatch)
    image = {"parameters": params(), "current": {"target": "releases/" + OLD},
             "units": {"fixture": "real launch input"}}
    monkeypatch.setattr(release, "preimage", lambda _: (image, b"", {}, {}))
    operator = SimpleNamespace(_require_operator_mutation=lambda *a, **k: None)
    result = release.run(operator, params())
    assert result["status"] == "task-dispatched"
    assert result["launch_preimage_sha256"] == release.digest(image)
    assert len(calls) == 1
    call = calls[0]
    assert json.loads(call["argv"][-1]) == image
    assert call["argv"][-3:-1] == ["grabowski_chronik_outbox_release", "--apply"]
    assert call["resource_keys"] == release.keys()
    assert call["resume_policy"] == "never"
    assert call["operation_identity"] == release.identity(params())
    assert call["chronik_bureau_task_id"] == release.BUREAU_TASK


def test_native_existing_failed_task_is_read_back_not_reexecuted(monkeypatch):
    calls = task_api(monkeypatch, prior={"task_id": "f" * 24})
    monkeypatch.setattr(release, "preimage", lambda _: pytest.fail("unexpected new preflight"))
    assert release.run(None, params())["status"] == "existing-task"
    assert calls == []


def test_no_change_does_not_launch_or_redeploy(monkeypatch):
    calls = task_api(monkeypatch)
    monkeypatch.setattr(release, "current", lambda: {"target": "releases/" + NEW})
    monkeypatch.setattr(release, "preimage", lambda _: pytest.fail("unexpected staging preflight"))
    assert release.run(None, params(expected_current=NEW))["status"] == "no-change"
    assert not calls


def test_worker_rejects_non_native_cgroup(monkeypatch):
    original = Path.read_text
    def read_text(path, *a, **kw):
        if str(path) == "/proc/self/cgroup":
            return "0::/user.slice/user-1000.slice/other.service\n"
        return original(path, *a, **kw)
    monkeypatch.setattr(Path, "read_text", read_text)
    with pytest.raises(release.ReleaseError, match="native systemd-user"):
        release.task_binding({"parameters": params()})


def test_verified_release_file_inventory(tmp_path):
    p = tmp_path / "release"
    p.mkdir()
    f = p / "file"
    f.write_bytes(b"fixture")
    manifest = {"file": {"sha256": hashlib.sha256(b"fixture").hexdigest(), "executable": False}}
    release.verify_export(p, manifest, exact=True)
    (p / "unexpected").write_text("extra")
    with pytest.raises(release.ReleaseError, match="inventory"):
        release.verify_export(p, manifest, exact=True)
    f.unlink()
    f.symlink_to(p / "unexpected")
    with pytest.raises(release.ReleaseError, match="symlink"):
        release.verify_export(p, manifest)


def release_root(tmp_path, monkeypatch):
    root = tmp_path / "chronik"
    (root / "releases" / OLD).mkdir(parents=True)
    (root / "releases" / NEW).mkdir()
    (root / "current").symlink_to("releases/" + OLD)
    monkeypatch.setattr(release, "ROOT", root)
    return root


def test_link_cas_and_original_release_preserved(tmp_path, monkeypatch):
    root = release_root(tmp_path, monkeypatch)
    before = release.current()
    attempt = {}
    after = release.replace_current(before, "releases/" + NEW, "f" * 24, attempt)
    assert after["target"] == "releases/" + NEW
    assert release.link_identity(after) == attempt["candidate"]
    assert (root / "releases" / OLD).is_dir()
    with pytest.raises(release.ReleaseError, match="preimage changed"):
        release.replace_current(before, "releases/" + OLD, "f" * 24, {})
    assert release.current() == after


def mock_transaction(tmp_path, monkeypatch, *, ledger_drift=False, restore_failure=False):
    root = release_root(tmp_path, monkeypatch)
    original_link = release.current()
    lock = tmp_path / "existing-lock"
    lock.touch(mode=0o600)
    intent = {u: {"ActiveState": "active", "UnitFileState": "enabled"} for u in release.TIMERS}
    image = {"parameters": params(), "current": original_link, "units": {"hash": "same"},
             "timer_intent": intent, "interpreter": "same",
             "writer_lock": {"device": 1, "inode": 2}}
    events = []
    binding = {"task_id": "f" * 24, "leases": []}
    monkeypatch.setattr(release, "task_binding", lambda _: binding)
    monkeypatch.setattr(release, "preimage", lambda _: (image, b"archive", {}, {}))
    monkeypatch.setattr(release, "stage", lambda *_: root / "releases" / NEW)
    monkeypatch.setattr(release, "verify_export", lambda *a, **kw: None)
    monkeypatch.setattr(release, "unit_hashes", lambda: image["units"])
    monkeypatch.setattr(release, "interpreter", lambda: image["interpreter"])
    monkeypatch.setattr(release, "timer_intent", lambda: intent)
    monkeypatch.setattr(release, "pause_timers", lambda _: events.append("pause"))
    def restore(_):
        events.append("restore")
        if restore_failure and events.count("restore") == 1:
            raise release.ReleaseError("fixture timer restore failure")
    monkeypatch.setattr(release, "restore_timers", restore)
    monkeypatch.setattr(release, "lock_fd", lambda _: os.open(lock, os.O_RDONLY))
    monkeypatch.setattr(release, "verify_quiescent", lambda _: binding)
    monkeypatch.setattr(release, "states", lambda _: {})
    monkeypatch.setattr(release, "gh", lambda _: {"protected": True, "commit": {"sha": NEW}})
    monkeypatch.setattr(release, "emit", lambda phase, **kw: events.append(phase))
    reads = []
    def ledger():
        reads.append(1)
        return {"digest": "drift" if ledger_drift and len(reads) > 1 else "same"}
    monkeypatch.setattr(release, "ledgers", ledger)
    return root, image, events


def test_native_transaction_observes_before_and_after_without_deployment(tmp_path, monkeypatch):
    root, image, events = mock_transaction(tmp_path, monkeypatch)
    release.apply(image)
    assert release.current()["target"] == "releases/" + NEW
    assert events == ["preflight", "staged", "pause", "before-switch",
                      "switch-verified", "restore", "activated"]
    assert (root / "releases" / OLD).is_dir()


def test_ledger_drift_rolls_back_pointer_without_ledger_write(tmp_path, monkeypatch):
    _, image, events = mock_transaction(tmp_path, monkeypatch, ledger_drift=True)
    with pytest.raises(release.ReleaseError, match="ledger changed"):
        release.apply(image)
    assert release.current()["target"] == "releases/" + OLD
    assert "rollback" in events and "activated" not in events
    assert events[-1] == "restore"


def test_failed_timer_restore_reverts_under_same_scope(tmp_path, monkeypatch):
    _, image, events = mock_transaction(tmp_path, monkeypatch, restore_failure=True)
    with pytest.raises(release.ReleaseError, match="timer restore"):
        release.apply(image)
    assert release.current()["target"] == "releases/" + OLD
    assert events.count("pause") == 2 and events.count("restore") == 2
    assert "rollback" in events and "activated" not in events
