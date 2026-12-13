"""Local Chronik outbox release convergence, using the existing durable TaskStore.

The task argv preserves the non-secret reviewed launch preimage; its private
managed stdout preserves the actual switch-time observations and outcomes.
Neither a started/completed task nor this module grants final Bureau acceptance.
No separate receipts, scheduler, service installation or ledger writes.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import subprocess
import sys
import tarfile
import time
from typing import Any

OPERATION = "native-chronik-outbox-release"
HOME = Path("/home/alex")
REPO = HOME / "repos/chronik"
ROOT = HOME / ".local/lib/chronik"
STATE = HOME / ".local/state"
BUREAU_TASK = "OPERATOR-INTEGRATION-LOOP-V1-FU-CHRONIK-PR318-ROLLOUT-20261130"
# The existing explicit, revocable owner grant in the StateStore (Rev 5).
GRANT_SHA256 = "40bda5b1221c509a274cd084e5ac6e2e11769e7b13f677c039d01f0bd6d4f8b7"
SERVICES = ("chronik-outbox-import.service", "chronik-outbox-compact.service")
TIMERS = ("chronik-outbox-import.timer", "chronik-outbox-compact.timer")
UNITS = SERVICES + TIMERS
PARAMETERS = ("expected_current", "target_revision", "compatible_revision",
              "compatibility_evidence_sha256", "compatibility_task_id")
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
TASK_UNIT = re.compile(r"/(grabowski-task-([0-9a-f]{24})-a([1-9][0-9]*)\.service)(?:/|$)")
MAX_EXPORT = 64 * 1024 * 1024


class ReleaseError(RuntimeError):
    pass


def require(condition: Any, message: str) -> None:
    if not condition:
        raise ReleaseError(message)


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


@contextmanager
def db(path: Path):
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
    finally:
        connection.close()


def grant() -> dict[str, Any]:
    with db(STATE / "bureau/bureau.sqlite3") as c:
        row = c.execute(
            "SELECT s.current_revision,s.spec_sha256,r.spec_json "
            "FROM task_specs s JOIN task_spec_revisions r "
            "ON r.task_id=s.task_id AND r.revision=s.current_revision "
            "WHERE s.task_id=?", (BUREAU_TASK,),
        ).fetchone()
    require(row is not None, "standing Chronik grant absent")
    spec = json.loads(row["spec_json"])
    require(digest(spec) == row["spec_sha256"], "standing grant TaskSpec digest mismatch")
    require(digest(spec.get("metadata", {}).get("rollout_authority_contract"))
            == GRANT_SHA256, "standing Chronik grant changed or revoked")
    return {"task_id": BUREAU_TASK, "revision": row["current_revision"],
            "spec_sha256": row["spec_sha256"], "grant_sha256": GRANT_SHA256}


def parameters_checked(parameters: dict[str, str]) -> dict[str, str]:
    require(isinstance(parameters, dict) and set(parameters) == set(PARAMETERS),
            "exact Chronik release parameters required")
    require(all(isinstance(parameters[k], str) and SHA40.fullmatch(parameters[k])
                for k in PARAMETERS[:3]), "exact Git revisions required")
    require(isinstance(parameters["compatibility_evidence_sha256"], str)
            and SHA256.fullmatch(parameters["compatibility_evidence_sha256"]),
            "existing compatibility evidence digest required")
    require(isinstance(parameters["compatibility_task_id"], str)
            and re.fullmatch(r"[0-9a-f]{24}", parameters["compatibility_task_id"]),
            "existing native compatibility task required")
    return dict(parameters)


def keys() -> list[str]:
    return sorted(["repo:" + str(REPO), "path:" + str(ROOT / "current"),
                   "path:" + str(ROOT / "releases"), *("service:" + u for u in UNITS)])


def plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    result = {
        "operation": OPERATION, "description": "Converge an exact compatible protected-main "
        "Chronik local outbox release through the native durable task lifecycle.",
        "parameter_names": list(PARAMETERS), "typed_builtin": True,
        "effect": "application_release",
        "steps": ["validate existing owner delegation and exact protected-main/compatibility evidence",
                  "persist exact launch preimage in the existing TaskStore",
                  "revalidate task leases, preimage and consumers; stage and switch",
                  "verify preserved ledger and unit bytes; restore original timer state"],
        "rollback": "Only restore the exact prior release on a documented failure under unchanged "
                    "task admission and quiescent consumers. No blind retry or historic reconstruction.",
        "does_not_establish": ["semantic compatibility from a digest alone",
                               "production import acceptance", "new authorization"],
    }
    if parameters is not None:
        result["parameters"] = parameters_checked(parameters)
        result["resource_keys"] = keys()
    return result


def command(*argv: str, timeout: int = 20) -> bytes:
    # Never relay raw Git/HTTP stderr: native authenticated clients keep their
    # credentials local. Only deliberately projected non-secret facts are logged.
    executable = Path(sys.executable).parent / argv[0]
    if argv[0] in {"git", "gh"} and executable.is_file():
        argv = (str(executable), *argv[1:])
    outcome = subprocess.run(argv, cwd=HOME, capture_output=True, timeout=timeout)
    require(outcome.returncode == 0, f"{Path(argv[0]).name} failed ({outcome.returncode})")
    return outcome.stdout


def git(*argv: str) -> bytes:
    return command("git", "-C", str(REPO), *argv)


def gh(path: str) -> Any:
    return json.loads(command("gh", "api", path))


def required_checks(revision: str, required: list[tuple[str, int | None]]) -> list[dict[str, Any]] | None:
    payload = gh(f"repos/heimgewebe/chronik/commits/{revision}/check-runs?per_page=100")
    runs = payload.get("check_runs", [])
    require(payload.get("total_count") == len(runs), "incomplete GitHub checks")
    selected = []
    missing = False
    for context, integration in required:
        matches = [r for r in runs if r.get("name") == context
                   and r.get("head_sha") == revision
                   and (integration is None or (r.get("app") or {}).get("id") == integration)]
        if not matches:
            missing = True
            continue
        check = max(matches, key=lambda x: x["id"])
        require(check.get("status") == "completed" and check.get("conclusion") == "success",
                "present required check is not successful")
        selected.append({"context": context, "id": check["id"], "head": revision,
                         "app_id": (check.get("app") or {}).get("id"), "conclusion": "success"})
    return None if missing else selected


def source(p: dict[str, str]) -> dict[str, Any]:
    target = p["target_revision"]
    require(git("remote", "get-url", "origin").decode().strip() in {
        "git@github.com:heimgewebe/chronik.git", "https://github.com/heimgewebe/chronik.git",
        "ssh://git@github.com/heimgewebe/chronik.git",
    }, "unexpected Chronik source origin")
    require(not git("status", "--porcelain").strip(), "source checkout is dirty")
    require(git("cat-file", "-t", target).strip() == b"commit", "target is not a commit")
    branch = gh("repos/heimgewebe/chronik/branches/main")
    require(branch.get("protected") is True and branch["commit"]["sha"] == target,
            "target is not current protected main")
    require(git("ls-remote", "origin", "refs/heads/main").decode().split()
            == [target, "refs/heads/main"], "source remote identity changed")
    rules = gh("repos/heimgewebe/chronik/rules/branches/main")
    required = set()
    for rule in rules:
        if rule.get("type") == "required_status_checks":
            r = rule["parameters"]
            require(r.get("strict_required_status_checks_policy") is True,
                    "strict protected checks required")
            required.update((c["context"], c.get("integration_id"))
                            for c in r["required_status_checks"])
    require(required, "no protected required-check policy observed")
    ordered = sorted(required, key=lambda item: (item[0], item[1] or -1))
    checks = required_checks(target, ordered)
    head = target
    merged_pr = None
    if checks is None:
        # Squash-merged exact reviewed trees may have an aggregate required
        # check only on the tested PR head. Never substitute a different tree.
        prs = gh(f"repos/heimgewebe/chronik/commits/{target}/pulls")
        matched = [r for r in prs if r.get("merge_commit_sha") == target
                   and r.get("merged_at") and r.get("base", {}).get("ref") == "main"
                   and r.get("head", {}).get("repo", {}).get("full_name") == "heimgewebe/chronik"]
        require(len(matched) == 1, "exact merged PR evidence missing")
        pr = matched[0]
        head = pr["head"]["sha"]
        require(SHA40.fullmatch(head) and git("rev-parse", head + "^{tree}")
                == git("rev-parse", target + "^{tree}"), "reviewed tree mismatch")
        checks = required_checks(head, ordered)
        merged_pr = pr["number"]
    require(checks is not None, "protected required checks not successful")
    # Existing semantic compatibility proof remains required. If it refers
    # to another commit, only documentation-only differences may reuse it.
    compatible = p["compatible_revision"]
    git("merge-base", "--is-ancestor", compatible, target)
    differences = git("diff", "--name-only", "-z", compatible, target).decode().split("\x00")
    require(all(not name or name.startswith("docs/") or name == "AGENTS.md"
                for name in differences), "compatibility proof is for different runtime code")
    return {"target": target, "protected": True, "rules_sha256": digest(rules),
            "checked_head": head, "merged_pr": merged_pr, "checks": checks,
            "tree": git("rev-parse", target + "^{tree}").decode().strip(),
            "compatibility_reference": p["compatibility_evidence_sha256"],
            "compatible_revision": compatible}


def archive(revision: str) -> tuple[bytes, dict[str, dict[str, Any]]]:
    raw = git("archive", "--format=tar", revision)
    require(len(raw) <= MAX_EXPORT, "export exceeds bounded local release size")
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        result = {}
        for m in t.getmembers():
            require((m.isfile() or m.isdir()) and not Path(m.name).is_absolute()
                    and ".." not in Path(m.name).parts, "unsafe export member")
            if m.isfile():
                require(m.name not in result, "duplicate export member")
                result[m.name] = {"sha256": sha(t.extractfile(m).read()), "executable": bool(m.mode & 0o111)}
    require(result, "empty export")
    return raw, result


def hash_file(path: Path) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1, "unsafe file identity")
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
        after = os.fstat(f.fileno())
        fields = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns, x.st_mode)
        require(fields(before) == fields(after) == fields(path.lstat()), "file changed while reading")
    return {"sha256": h.hexdigest(), "device": before.st_dev, "inode": before.st_ino,
            "size": before.st_size, "mode": stat.S_IMODE(before.st_mode)}


def verify_export(directory: Path, manifest: dict[str, dict[str, Any]], *, exact: bool = False) -> None:
    require(directory.is_dir() and not directory.is_symlink(), "release directory missing or unsafe")
    for name, expected in manifest.items():
        path = directory / name
        require(path.resolve() == path, "release contains symlink")
        actual = hash_file(path)
        require(actual["sha256"] == expected["sha256"]
                and bool(actual["mode"] & 0o111) == expected["executable"], "release file mismatch")
    if exact:
        actual_names = set()
        for path in directory.rglob("*"):
            require(not path.is_symlink() and (path.is_file() or path.is_dir()),
                    "unexpected release artifact")
            if path.is_file():
                actual_names.add(path.relative_to(directory).as_posix())
        require(actual_names == set(manifest), "unexpected release file inventory")


def unit_hashes() -> dict[str, Any]:
    return {u: hash_file(HOME / ".config/systemd/user" / u) for u in UNITS}


def states(names: tuple[str, ...]) -> dict[str, dict[str, str]]:
    raw = command("systemctl", "--user", "show", *names, "-p",
                  "Id,ActiveState,SubState,UnitFileState,MainPID,FragmentPath", "--no-pager").decode()
    rows = [dict(line.split("=", 1) for line in chunk.splitlines() if "=" in line)
            for chunk in raw.strip().split("\n\n")]
    result = {x["Id"]: x for x in rows if "Id" in x}
    require(set(result) == set(names), "unit readback incomplete")
    for name, row in result.items():
        require(row.get("FragmentPath") == str(HOME / ".config/systemd/user" / name),
                "unit origin changed")
    return result


def timer_intent() -> dict[str, dict[str, str]]:
    result = {name: {k: row[k] for k in ("ActiveState", "UnitFileState")}
              for name, row in states(TIMERS).items()}
    require(all(row["ActiveState"] in {"active", "inactive"} for row in result.values()),
            "unstable timer state")
    return result


def current() -> dict[str, Any]:
    link = ROOT / "current"
    info = link.lstat()
    value = os.readlink(link)
    require(stat.S_ISLNK(info.st_mode) and info.st_uid == os.getuid()
            and re.fullmatch(r"releases/[0-9a-f]{40}", value), "unsafe current link")
    return {"target": value, "device": info.st_dev, "inode": info.st_ino,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def interpreter() -> str:
    return str((ROOT / "runtime-python/bin/python3").resolve(strict=True))


def compatibility_binding(p: dict[str, str]) -> dict[str, Any]:
    """Bind the existing native test receipt; semantic review is still required.

    A test task for an exact compatible revision uses the existing operation
    identity purpose chronik-outbox-compatibility, its actual export SHA256 as
    source fingerprint, and scope_sha256=digest({"interpreter": interpreter(),
    "scope": "chronik-outbox-local-runtime"}). No separate registry is involved.
    A later compatible docs-only revision reuses that task unchanged.
    """
    with db(STATE / "grabowski/tasks.sqlite3") as c:
        row = c.execute(
            "SELECT task_id,host,state,argv_sha256,launcher_json,terminalization_sha256,"
            "lifecycle_receipt_sha256 FROM tasks WHERE task_id=?", (p["compatibility_task_id"],)
        ).fetchone()
    require(row is not None and row["host"] == "heim-pc" and row["state"] == "completed"
            and SHA256.fullmatch(row["terminalization_sha256"] or "")
            and row["lifecycle_receipt_sha256"] == p["compatibility_evidence_sha256"],
            "existing native compatibility receipt not established")
    launch = json.loads(row["launcher_json"])
    binding = launch.get("operation_identity") or {}
    compatible_raw, _ = archive(p["compatible_revision"])
    require(binding.get("purpose") == "chronik-outbox-compatibility"
            and binding.get("repository_head") == p["compatible_revision"]
            and binding.get("source_fingerprint_sha256") == sha(compatible_raw)
            and binding.get("scope_sha256") == digest({
                "interpreter": interpreter(), "scope": "chronik-outbox-local-runtime"}),
            "compatibility receipt source/interpreter binding mismatch")
    return {"task_id": row["task_id"], "argv_sha256": row["argv_sha256"],
            "terminalization_sha256": row["terminalization_sha256"],
            "lifecycle_receipt_sha256": row["lifecycle_receipt_sha256"],
            "operation_identity": binding}


def preimage(p: dict[str, str]) -> tuple[dict[str, Any], bytes, dict[str, Any], dict[str, Any]]:
    require(command("hostname").strip() == b"heim-pc", "wrong Chronik host")
    bound = current()
    require(bound["target"] == "releases/" + p["expected_current"], "unexpected active release")
    require(p["expected_current"] != p["target_revision"], "no release change")
    src = source(p)
    oldraw, oldfiles = archive(p["expected_current"])
    raw, files = archive(p["target_revision"])
    verify_export(ROOT / bound["target"], oldfiles)
    require(not os.path.lexists(ROOT / "releases" / p["target_revision"]),
            "unexpected candidate directory; reconcile without overwriting")
    image = {"parameters": p, "grant": grant(), "source": src, "current": bound,
             "old_archive_sha256": sha(oldraw), "target_archive_sha256": sha(raw),
             "old_files": len(oldfiles), "target_files": len(files),
             "old_manifest_sha256": digest(oldfiles), "target_manifest_sha256": digest(files),
             "units": unit_hashes(), "timer_intent": timer_intent(), "interpreter": interpreter(),
             "writer_lock": lock_identity(), "compatibility": compatibility_binding(p),
             "resource_keys": keys(), "ledger_directory": str(STATE / "chronik/data")}
    return image, raw, files, oldfiles


def identity(p: dict[str, str]) -> dict[str, str]:
    # Changes in a compatibility reference must not accidentally authorize
    # a second execution of the same old/new release transaction.
    return {"repository_head": p["target_revision"], "source_fingerprint_sha256": digest({
                "expected_current": p["expected_current"], "target_revision": p["target_revision"]}),
            "purpose": OPERATION, "scope_sha256": digest(keys())}


def task_argv(image: dict[str, Any]) -> list[str]:
    return [sys.executable, "-B", "-m", "grabowski_chronik_outbox_release",
            "--apply", canonical(image)]


def run(operator: Any, parameters: dict[str, str]) -> dict[str, Any]:
    """Only invoked after the native operation ingress has admitted the owner."""
    import grabowski_tasks as tasks
    p = parameters_checked(parameters)
    # Stable identity, independent of dynamic preimages or the retry time.
    normalized = tasks._normalize_task_operation_identity(identity(p), cwd=str(HOME))
    prior = tasks._latest_task_for_operation_identity(normalized["operation_identity_sha256"])
    if prior is not None:
        return {"operation": OPERATION, "status": "existing-task",
                "task": tasks.grabowski_task_status(str(prior["task_id"])),
                "does_not_establish": ["production acceptance", "retry authority"]}
    if p["expected_current"] == p["target_revision"]:
        require(current()["target"] == "releases/" + p["target_revision"], "unexpected active release")
        return {"operation": OPERATION, "status": "no-change", "task_started": False}
    image, _, _, _ = preimage(p)
    operator._require_operator_mutation("terminal_execute", host="heim-pc", path=str(HOME))
    for key in keys():
        operator._require_operator_mutation("resource_lease", host="heim-pc",
                                           path=key[5:] if key.startswith("path:") else None)
    # The existing TaskStore persists this entire non-secret preimage as argv,
    # before dispatch. It owns admission, deduplication, output and terminalization.
    result = tasks.grabowski_task_start(
        host="heim-pc", cwd=str(HOME), argv=task_argv(image), runtime_seconds=600,
        resource_keys=keys(), resume_policy="never", operation_identity=identity(p),
        chronik_outbox=True, chronik_operation="deploy", chronik_component="chronik-outbox-runtime",
        chronik_bureau_task_id=BUREAU_TASK,
    )
    return {"operation": OPERATION, "status": "task-dispatched",
            "launch_preimage_sha256": digest(image), "task": result["task"],
            "does_not_establish": ["activation completion", "production acceptance"]}


def task_binding(image: dict[str, Any]) -> dict[str, Any]:
    from grabowski_command_identity import argv_sha256
    matches = set(TASK_UNIT.findall(Path("/proc/self/cgroup").read_text()))
    require(len(matches) == 1, "release requires native systemd-user task identity")
    unit, task_id, attempt = next(iter(matches))
    with db(STATE / "grabowski/tasks.sqlite3") as c:
        row = c.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    require(row is not None and row["host"] == "heim-pc" and row["unit"] == unit
            and row["authoritative_unit"] == unit and row["attempt"] == int(attempt)
            and row["execution_backend"] == "systemd-user" and row["systemd_scope"] == "user"
            and row["state"] in {"launching", "running"} and row["resume_policy"] == "never"
            and row["cwd"] == str(HOME), "native task record mismatch")
    argv = json.loads(row["argv_json"])
    require(argv[1:] == task_argv(image)[1:]
            and Path(argv[0]).resolve() == Path(sys.executable).resolve()
            and argv_sha256(argv) == row["argv_sha256"], "native task argv binding mismatch")
    launcher = json.loads(row["launcher_json"])
    require(launcher.get("task_output_managed_from_attempt") == 1
            and all(launcher.get("operation_identity", {}).get(k) == v
                    for k, v in identity(image["parameters"]).items()),
            "native durable output or operation identity absent")
    owner = "task:" + task_id
    require(row["lease_owner_id"] == owner and sorted(json.loads(row["resource_keys_json"])) == keys(),
            "native task lease scope mismatch")
    with db(STATE / "grabowski/resources.sqlite3") as c:
        leases = [dict(x) for x in c.execute(
            "SELECT resource_key,owner_id,acquired_at_unix,updated_at_unix,expires_at_unix,metadata_sha256 "
            "FROM leases WHERE owner_id=? ORDER BY resource_key", (owner,))]
    require([x["resource_key"] for x in leases] == keys()
            and all(x["expires_at_unix"] > time.time() + 30 for x in leases), "native leases missing or expiring")
    require(grant() == image["grant"], "standing grant changed after launch")
    return {"task_id": task_id, "unit": unit, "argv_sha256": row["argv_sha256"], "leases": leases}


def emit(phase: str, **facts: Any) -> None:
    print(canonical({"schema_version": 1, "kind": "grabowski.chronik_release_task_observation",
                     "phase": phase, "observed_at_unix_ns": time.time_ns(), **facts}), flush=True)


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage(image: dict[str, Any], raw: bytes, files: dict[str, Any]) -> Path:
    target = ROOT / "releases" / image["parameters"]["target_revision"]
    # Exclusive directory creation; never replace an unexpected existing directory.
    target.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        t.extractall(target, filter="data")
    verify_export(target, files, exact=True)
    for name in files:
        fd = os.open(target / name, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    for folder in sorted({(target / name).parent for name in files}, key=lambda x: -len(x.parts)):
        fsync_dir(folder)
    fsync_dir(target)
    fsync_dir(target.parent)
    return target


def wait_consumers() -> None:
    deadline = time.monotonic() + 25
    while True:
        rows = states(SERVICES)
        if all(r.get("ActiveState") == "inactive" and r.get("MainPID") == "0" for r in rows.values()):
            return
        require(time.monotonic() < deadline, "consumer did not finish naturally")
        time.sleep(0.2)


def direct_cli_pids() -> list[int]:
    found = []
    for p in Path("/proc").iterdir():
        if not p.name.isdigit() or int(p.name) == os.getpid():
            continue
        try:
            if p.stat().st_uid != os.getuid():
                continue
            args = (p / "cmdline").read_bytes().split(b"\x00")
            cwd = (p / "cwd").resolve(strict=True)
            for raw in args:
                arg = Path(os.fsdecode(raw))
                if arg.name not in {"coding_memory.py", "knowledge_ledger.py", "identity_index_boot_recovery.py"}:
                    continue
                path = (arg if arg.is_absolute() else cwd / arg).resolve()
                if path.is_relative_to(ROOT) or path.is_relative_to(REPO):
                    found.append(int(p.name))
                    break
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return found


def ledgers() -> dict[str, Any]:
    return {name: hash_file(STATE / "chronik/data" / name)
            for name in ("agent.ledger.jsonl", "knowledge.ledger.jsonl")}


def pause_timers(intent: dict[str, Any]) -> None:
    actual = timer_intent()
    require(all(actual[u]["UnitFileState"] == intent[u]["UnitFileState"]
                and (intent[u]["ActiveState"] == "active" or actual[u]["ActiveState"] == "inactive")
                for u in TIMERS), "timer policy or inactive timer changed")
    active = tuple(u for u in TIMERS if actual[u]["ActiveState"] == "active")
    if active:
        command("systemctl", "--user", "stop", *active)
    require(all(r["ActiveState"] == "inactive" for r in states(TIMERS).values()),
            "timer quiescence not established")
    wait_consumers()


def restore_timers(intent: dict[str, Any]) -> None:
    actual = timer_intent()
    require(all(actual[u]["UnitFileState"] == intent[u]["UnitFileState"]
                and (intent[u]["ActiveState"] == "active" or actual[u]["ActiveState"] == "inactive")
                for u in TIMERS), "timer policy changed; reconcile instead of overwriting")
    active = tuple(u for u in TIMERS if intent[u]["ActiveState"] == "active"
                   and actual[u]["ActiveState"] == "inactive")
    if active:
        command("systemctl", "--user", "start", *active)
    require(timer_intent() == intent, "timer state restoration incomplete")


def lock_identity() -> dict[str, int]:
    path = STATE / "grabowski/chronik-outbox/.writer-compaction.lock"
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600,
            "existing writer lock identity invalid")
    return {"device": st.st_dev, "inode": st.st_ino}


def lock_fd(expected: dict[str, int]) -> int:
    path = STATE / "grabowski/chronik-outbox/.writer-compaction.lock"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
                and {"device": st.st_dev, "inode": st.st_ino} == expected == lock_identity(),
                "existing writer lock identity changed")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def link_identity(value: dict[str, Any]) -> dict[str, Any]:
    return {k: value[k] for k in ("device", "inode", "target")}


def replace_current(expected: dict[str, Any], target: str, task_id: str,
                    attempt: dict[str, Any]) -> dict[str, Any]:
    require(current() == expected, "current preimage changed")
    temp = ROOT / "releases" / (".current-" + task_id)
    os.symlink(target, temp)
    info = temp.lstat()
    candidate = {"target": target, "device": info.st_dev, "inode": info.st_ino}
    # The candidate identity remains available if a post-replace read/fsync
    # fails. It is not authority to replace any other observed link.
    attempt["candidate"] = candidate
    try:
        require(current() == expected, "current preimage changed before switch")
        os.replace(temp, ROOT / "current")
        observed = current()
        require(link_identity(observed) == candidate, "current readback mismatch")
        attempt["postimage"] = observed
        fsync_dir(ROOT)
        return observed
    finally:
        # Only the temporary link this attempt created, not a release.
        if temp.is_symlink():
            st = temp.lstat()
            if {"target": os.readlink(temp), "device": st.st_dev, "inode": st.st_ino} == candidate:
                temp.unlink()


def verify_quiescent(image: dict[str, Any]) -> dict[str, Any]:
    require(unit_hashes() == image["units"] and interpreter() == image["interpreter"],
            "unit/interpreter drift")
    require(lock_identity() == image["writer_lock"], "writer lock drift")
    require(not direct_cli_pids(), "direct CLI activity overlaps release")
    require(all(r["ActiveState"] == "inactive" for r in states(TIMERS).values()),
            "timer quiescence lost")
    require(all(r["ActiveState"] == "inactive" and r["MainPID"] == "0"
                for r in states(SERVICES).values()), "consumer quiescence lost")
    return task_binding(image)


def apply(image: dict[str, Any]) -> None:
    p = parameters_checked(image["parameters"])
    binding = task_binding(image)
    observed, raw, files, oldfiles = preimage(p)
    require(observed == image, "launch preimage changed")
    emit("preflight", binding=binding, preimage=image, preimage_sha256=digest(image))
    target = stage(image, raw, files)
    emit("staged", target=str(target), archive_sha256=sha(raw), files=len(files))
    intent = image["timer_intent"]
    attempt: dict[str, Any] = {}
    fd = None
    coordinated = False
    try:
        require(timer_intent() == intent and unit_hashes() == image["units"]
                and current() == image["current"], "pre-coordination drift")
        task_binding(image)
        coordinated = True
        pause_timers(intent)
        fd = lock_fd(image["writer_lock"])
        binding = verify_quiescent(image)
        require(current() == image["current"], "current preimage changed")
        branch = gh("repos/heimgewebe/chronik/branches/main")
        require(branch.get("protected") is True and branch["commit"]["sha"] == p["target_revision"],
                "protected source changed before switch")
        ledger_before = ledgers()
        # Revalidate the actual task/consumer identity after the potentially
        # longer read, at the exact edge before the symlink effect.
        binding = verify_quiescent(image)
        require(current() == image["current"], "current preimage changed before switch")
        emit("before-switch", binding=binding, current=image["current"], units=image["units"],
             consumers=states(SERVICES), timers=states(TIMERS), ledger=ledger_before,
             writer_lock=image["writer_lock"])
        switched = replace_current(image["current"], "releases/" + p["target_revision"],
                                   binding["task_id"], attempt)
        verify_export(target, files, exact=True)
        verify_export(ROOT / image["current"]["target"], oldfiles)
        require(unit_hashes() == image["units"] and interpreter() == image["interpreter"],
                "unit/interpreter drift after switch")
        require(ledgers() == ledger_before, "ledger changed across local switch")
        emit("switch-verified", current=switched, ledger=ledger_before,
             archive_sha256=sha(raw), files=len(files))
        os.close(fd)
        fd = None
        require(unit_hashes() == image["units"], "unit drift before timer restoration")
        restore_timers(intent)
        require(current() == switched and unit_hashes() == image["units"]
                and interpreter() == image["interpreter"], "final release readback mismatch")
    except BaseException as exc:
        emit("failure", error_type=type(exc).__name__,
             reason=str(exc) if isinstance(exc, ReleaseError) else "native execution error")
        try:
            if "candidate" in attempt:
                live = current()
                if (link_identity(live) == attempt["candidate"]
                        and ("postimage" not in attempt or live == attempt["postimage"])):
                    # For post-restoration failures, quiesce again only within
                    # the original timer scope. Never kill a running consumer.
                    if fd is None:
                        pause_timers(intent)
                        fd = lock_fd(image["writer_lock"])
                    binding = verify_quiescent(image)
                    require(current() == live, "foreign current change before rollback")
                    verify_export(ROOT / image["current"]["target"], oldfiles)
                    restored = replace_current(live, image["current"]["target"], binding["task_id"], {})
                    emit("rollback", current=restored)
                elif live != image["current"]:
                    emit("reconcile-required", reason="foreign current identity; no rollback attempted")
        finally:
            if fd is not None:
                os.close(fd)
            if coordinated:
                require(unit_hashes() == image["units"], "unit drift; do not restore foreign configuration")
                restore_timers(intent)
        raise
    emit("activated", current=switched, timers=timer_intent(), units=image["units"],
         interpreter=image["interpreter"], rollback_target=image["current"]["target"],
         functional_acceptance="pending_regular_import_and_get")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2 or args[0] != "--apply":
        return 2
    def interrupted(signum: int, _frame: Any) -> None:
        raise RuntimeError("native task interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        apply(json.loads(args[1]))
    except Exception as exc:
        # Intentionally omit arbitrary subprocess arguments/output.
        emit("failed-or-reconcile", error_type=type(exc).__name__,
             reason=str(exc) if isinstance(exc, ReleaseError) else "native execution error")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
