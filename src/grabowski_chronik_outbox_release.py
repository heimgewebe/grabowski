"""Local Chronik outbox release convergence, using the existing durable TaskStore.

The task argv preserves the non-secret reviewed launch preimage; its private
managed stdout preserves the actual switch-time observations and outcomes.
Neither a started/completed task nor this module grants final Bureau acceptance.
No separate receipts, service installation or ledger writes. The parameterless
convergence tick (``converge``) is only a wake-up for the same two native
transitions; an external timer (heim-pc) invokes it periodically.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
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
import tempfile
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
                   "path:" + str(ROOT / "releases"), *("service:user-systemd:" + u for u in UNITS)])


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
    # The release reads an already materialized Git source. Status must not
    # refresh its index, invoke fsmonitor, or lazy-fetch objects.
    return command(
        "git", "--no-optional-locks", "--no-lazy-fetch",
        "-c", "core.fsmonitor=false", "-C", str(REPO), *argv,
    )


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
    # Compare both complete exported runtime inventories, not rename-sensitive
    # destination names. Only docs and AGENTS.md are excluded from runtime.
    _, tested = archive(compatible)
    _, proposed = archive(target)
    require(runtime_manifest(tested) == runtime_manifest(proposed),
            "compatibility proof is for different runtime code")
    return {"target": target, "protected": True, "rules_sha256": digest(rules),
            "checked_head": head, "merged_pr": merged_pr, "checks": checks,
            "tree": git("rev-parse", target + "^{tree}").decode().strip(),
            "compatibility_reference": p.get("compatibility_evidence_sha256"),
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


def runtime_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in manifest.items()
            if name != "AGENTS.md" and not name.startswith("docs/")}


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
                  "Id,ActiveState,SubState,UnitFileState,MainPID,FragmentPath,"
                  "ActiveEnterTimestampMonotonic,InactiveEnterTimestampMonotonic", "--no-pager").decode()
    rows = [dict(line.split("=", 1) for line in chunk.splitlines() if "=" in line)
            for chunk in raw.strip().split("\n\n")]
    result = {x["Id"]: x for x in rows if "Id" in x}
    require(set(result) == set(names), "unit readback incomplete")
    for name, row in result.items():
        require(row.get("FragmentPath") == str(HOME / ".config/systemd/user" / name),
                "unit origin changed")
    return result


def timer_intent() -> dict[str, dict[str, str]]:
    result = {name: {k: row[k] for k in ("ActiveState", "UnitFileState",
                  "ActiveEnterTimestampMonotonic", "InactiveEnterTimestampMonotonic")}
              for name, row in states(TIMERS).items()}
    require(all(row["ActiveState"] in {"active", "inactive"} for row in result.values()),
            "unstable timer state")
    return result


def link_state(link: Path) -> dict[str, Any]:
    info = link.lstat()
    value = os.readlink(link)
    require(stat.S_ISLNK(info.st_mode) and info.st_uid == os.getuid()
            and re.fullmatch(r"releases/[0-9a-f]{40}", value), "unsafe current link")
    return {"target": value, "device": info.st_dev, "inode": info.st_ino,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def current() -> dict[str, Any]:
    return link_state(ROOT / "current")


def immutable_build_file(path: Path) -> dict[str, str]:
    resolved = path.resolve(strict=True)
    metadata = resolved.stat()
    require(resolved.is_relative_to(Path("/nix/store"))
            and stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
            and not metadata.st_mode & 0o222, "interpreter build file is not immutable")
    return {"path": str(resolved), "sha256": sha(resolved.read_bytes())}


def interpreter() -> dict[str, Any]:
    executable = ROOT / "runtime-python/bin/python3"
    binary = immutable_build_file(executable)
    config = ROOT / "runtime-python/pyvenv.cfg"
    return {"entrypoint": str(executable), "resolved": binary["path"],
            "binary_sha256": binary["sha256"],
            "venv_config": immutable_build_file(config) if config.exists() else None}


def module_sha256() -> str:
    return sha(Path(__file__).resolve(strict=True).read_bytes())


def compatibility_argv(revision: str, archive_sha256: str, interpreter_sha256: str) -> list[str]:
    return [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--compatibility",
            revision, archive_sha256, interpreter_sha256]


def compatibility_identity(revision: str, export_sha256: str, build: dict[str, Any]) -> dict[str, str]:
    return {"purpose": "chronik-outbox-compatibility", "repository_head": revision,
            "source_fingerprint_sha256": export_sha256,
            "scope_sha256": digest({"interpreter": build, "scope": "chronik-outbox-local-runtime"})}


def compatibility(revision: str, export_sha256: str, interpreter_sha256: str) -> None:
    """Actual isolated CLI integration, never a production acceptance.

    Run the canonical importer and compactor against a private temporary data
    root using the existing installed interpreter. No service or release change.
    """
    require(SHA40.fullmatch(revision) and SHA256.fullmatch(export_sha256)
            and SHA256.fullmatch(interpreter_sha256), "invalid compatibility input")
    reviewed = source({"target_revision": revision, "compatible_revision": revision})
    raw, files = archive(revision)
    build = interpreter()
    require(sha(raw) == export_sha256 and digest(build) == interpreter_sha256,
            "compatibility source/interpreter drift")
    with tempfile.TemporaryDirectory(prefix="chronik-compatibility-") as directory:
        root = Path(directory)
        export = root / "export"
        export.mkdir()
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            t.extractall(export, filter="data")
        verify_export(export, files, exact=True)
        state = root / "state"
        data = state / "chronik/data"
        data.mkdir(parents=True)
        outbox = state / "grabowski/chronik-outbox"
        outbox.mkdir(parents=True)
        receipts = state / "chronik/import-receipts"
        receipts.mkdir()
        record = {"record_key": "isolated-local-outbox-compatibility",
                  "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                  "source": {"system": "heimgewebe/grabowski", "component": "operator-knowledge"},
                  "subject": {"repo": "heimgewebe/chronik", "component": "compatibility"},
                  "knowledge_type": "observation", "epistemic_status": "observed",
                  "statement": "Isolated compatibility fixture: Secret-, Netzwerk- and Rollback terms.",
                  "evidence_refs": ["git:" + revision]}
        record_path = root / "record.json"
        record_path.write_text(canonical(record), encoding="utf-8")
        env = {"HOME": str(root), "PATH": "/run/current-system/sw/bin", "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}
        def cli(tool: str, *args: str) -> dict[str, Any]:
            argv = [build["entrypoint"], "-B", str(export / "tools" / tool), *args]
            result = subprocess.run(argv, cwd=export, env=env, capture_output=True, timeout=90)
            require(result.returncode == 0, "isolated Chronik CLI failed: " + tool)
            return json.loads(result.stdout)
        capture = cli("knowledge_ledger.py", "--data-dir", str(data), "--outbox-root",
                      str(outbox), "capture", "--record", str(record_path))
        imported = cli("coding_memory.py", "--data-dir", str(data), "import-outbox",
                       "--outbox-root", str(state), "--receipt-dir", str(receipts),
                       "--output-mode", "summary")
        got = cli("knowledge_ledger.py", "--data-dir", str(data), "get",
                  "--event-id", capture["event_id"])
        require(got.get("found") is True
                and got.get("ledger_snapshot", {}).get("integrity_valid") is True
                and all(got["event"].get(k) == v for k, v in record.items()),
                "isolated literal readback failed")
        compacted = cli("coding_memory.py", "--data-dir", str(data), "compact-outbox",
                        "--outbox-root", str(state), "--receipt-dir", str(receipts),
                        "--grace-seconds", "86400", "--max-sources", "256",
                        "--max-bytes", "67108864", "--apply")
        require(interpreter() == build, "interpreter changed during compatibility")
        emit("isolated-compatibility", revision=revision, export_sha256=export_sha256,
             interpreter=build, executor_sha256=module_sha256(),
             source=reviewed, capture_sha256=digest(capture), import_sha256=digest(imported),
             get_sha256=digest(got), compact_sha256=digest(compacted),
             result="passed", production_acceptance=False)


def task_output_path(task_id: str, attempt: int = 1) -> Path:
    require(re.fullmatch(r"[0-9a-f]{24}", task_id) and attempt == 1, "invalid managed task identity")
    return STATE / "grabowski/task-output" / (".grabowski-task-output-" + task_id + "-a1") / "stdout.log"


def open_task_output(task_id: str):
    path = task_output_path(task_id)
    for directory in (path.parent, path.parent.parent):
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
                and not st.st_mode & 0o077, "unsafe managed task output directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if not (stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
            and not st.st_mode & 0o077 and st.st_size <= 8 * 1024 * 1024):
        os.close(fd)
        raise ReleaseError("unsafe managed task stdout")
    return fd


def immutable_worker(path: str) -> bool:
    source = Path(path).resolve(strict=True)
    metadata = source.stat()
    return (source.is_relative_to(Path("/nix/store")) and stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == 0 and not metadata.st_mode & 0o022
            and source.name == Path(__file__).name and sha(source.read_bytes()) == module_sha256())


def retained_observations(record: dict[str, Any], launcher: dict[str, Any]) -> dict[str, Any] | None:
    """Project only the fixed native worker's bounded non-secret observations.

    Called by TaskStore at terminalization, before output retention can remove
    stdout. Missing or partial output is recorded honestly and never blocks
    lease release or manufactures acceptance.
    """
    from grabowski_command_identity import argv_sha256
    argv = json.loads(record["argv_json"])
    admission = launcher.get("chronik_release_admission")
    mode = None
    if isinstance(admission, dict) and admission.get("kind") == "grabowski.chronik_release_admission":
        mode = "release"
    elif (len(argv) == 8 and argv[1:3] == ["-I", "-B"] and argv[4] == "--compatibility"
          and Path(argv[3]).name == "grabowski_chronik_outbox_release.py"
          and SHA40.fullmatch(argv[5]) and SHA256.fullmatch(argv[6]) and SHA256.fullmatch(argv[7])):
        # Do not project candidate worktree tests or caller-chosen arbitrary
        # executable output into authoritative native compatibility evidence.
        if immutable_worker(argv[3]):
            mode = "compatibility"
    if mode is None:
        return None
    result = {"schema_version": 1, "kind": "grabowski.chronik_release_terminal_evidence",
              "mode": mode, "host": record["host"], "task_id": record["task_id"],
              "argv": argv, "argv_sha256": record["argv_sha256"], "admission": admission,
              "operation_identity": launcher.get("operation_identity"),
              "status": "unavailable", "observations": []}
    try:
        require(argv_sha256(argv) == record["argv_sha256"]
                and record["host"] == "heim-pc" and int(record["attempt"]) == 1
                and launcher.get("task_output_managed_from_attempt") == 1,
                "native terminal observation identity mismatch")
        if mode == "release":
            require(admission.get("argv_sha256") == record["argv_sha256"]
                    and admission.get("preimage_sha256") == digest(json.loads(argv[-1])),
                    "native terminal admission mismatch")
        with os.fdopen(open_task_output(record["task_id"]), "rb") as f:
            raw = f.read(256 * 1024 + 1)
        require(len(raw) <= 256 * 1024, "native observation budget exceeded")
        result["stdout_sha256"] = sha(raw)
        allowed = {"preflight", "stage-intent", "stage-publish-intent", "staged",
                   "timer-stop-intent", "timer-stopped", "before-switch",
                   "link-exchange-intent", "link-exchanged", "foreign-preimage-preserved",
                   "foreign-preimage-restored", "rollback", "switch-verified",
                   "timer-start-intent", "timer-restored", "activated", "failure",
                   "reconcile-required", "failed-or-reconcile", "isolated-compatibility"}
        valid = raw.endswith(b"\n")
        for line in raw.splitlines():
            try:
                item = json.loads(line)
                if (not isinstance(item, dict) or item.get("schema_version") != 1
                    or item.get("kind") != "grabowski.chronik_release_task_observation"
                    or item.get("phase") not in allowed
                    or type(item.get("observed_at_unix_ns")) is not int):
                    valid = False
                    continue
                result["observations"].append(item)
            except (ValueError, TypeError):
                valid = False
        result["status"] = "captured" if valid and result["observations"] else "partial"
    except (OSError, ValueError, TypeError, ReleaseError) as exc:
        result["error_type"] = type(exc).__name__
    return result


def compatibility_receipt(task_id: str, expected_digest: str) -> dict[str, Any]:
    require(re.fullmatch(r"[0-9a-f]{24}", task_id) and SHA256.fullmatch(expected_digest),
            "invalid native compatibility receipt identity")
    for suffix in (".json", ".lifecycle.json"):
        path = STATE / "grabowski/tasks.outcomes" / (task_id + suffix)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                    and st.st_nlink == 1 and not st.st_mode & 0o077
                    and st.st_size <= 1024 * 1024, "unsafe native lifecycle receipt")
            receipt = json.load(f)
        require(receipt.get("receipt_sha256") == digest({
            k: v for k, v in receipt.items() if k != "receipt_sha256"}),
            "native lifecycle receipt integrity mismatch")
        if receipt["receipt_sha256"] == expected_digest:
            require(receipt.get("schema_version") == 2
                    and receipt.get("kind") == "grabowski_task_lifecycle_receipt"
                    and receipt.get("task_id") == task_id and receipt.get("attempt") == 1
                    and receipt.get("state") == "completed"
                    and receipt.get("observation_sha256") == digest(receipt.get("observation", {})),
                    "native compatibility receipt not established")
            return receipt
    raise ReleaseError("existing native compatibility receipt not established")


def compatibility_binding(p: dict[str, str]) -> dict[str, Any]:
    from grabowski_command_identity import argv_sha256
    receipt = compatibility_receipt(p["compatibility_task_id"], p["compatibility_evidence_sha256"])
    retained = receipt["observation"].get("chronik_release_terminal_evidence") or {}
    require(retained.get("kind") == "grabowski.chronik_release_terminal_evidence"
            and retained.get("mode") == "compatibility" and retained.get("status") == "captured"
            and retained.get("task_id") == receipt["task_id"] and retained.get("host") == "heim-pc"
            and retained.get("argv_sha256") == receipt.get("argv_sha256")
            and len(retained.get("observations", [])) == 1,
            "native actual compatibility result missing or drifted")
    binding = retained.get("operation_identity") or {}
    compatible_raw, _ = archive(p["compatible_revision"])
    build = interpreter()
    fingerprint = sha(compatible_raw)
    expected_identity = compatibility_identity(p["compatible_revision"], fingerprint, build)
    require(all(binding.get(k) == v for k, v in expected_identity.items()),
            "compatibility receipt source/interpreter binding mismatch")
    argv = retained.get("argv")
    expected = compatibility_argv(p["compatible_revision"], fingerprint, digest(build))
    require(isinstance(argv, list) and len(argv) == len(expected)
            and argv[1:3] == expected[1:3] and argv[4:] == expected[4:]
            and Path(argv[0]).resolve() == Path(expected[0]).resolve()
            and immutable_worker(argv[3]) and argv_sha256(argv) == receipt["argv_sha256"],
            "compatibility invocation is not the fixed approved worker")
    proof = retained["observations"][0]
    require(proof.get("kind") == "grabowski.chronik_release_task_observation"
            and proof.get("phase") == "isolated-compatibility"
            and proof.get("result") == "passed" and proof.get("production_acceptance") is False
            and proof.get("revision") == p["compatible_revision"]
            and proof.get("export_sha256") == fingerprint and proof.get("interpreter") == build
            and proof.get("executor_sha256") == module_sha256()
            and all(SHA256.fullmatch(proof.get(k, "")) for k in (
                "capture_sha256", "import_sha256", "get_sha256", "compact_sha256")),
            "native actual compatibility result missing or drifted")
    return {"task_id": receipt["task_id"], "argv_sha256": receipt["argv_sha256"],
            "lifecycle_receipt_sha256": receipt["receipt_sha256"],
            "operation_identity": binding, "proof_sha256": digest(proof)}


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
    return [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
            "--apply", canonical(image)]


def admission_for_task(argv: list[str], *, host: str, cwd: str | None,
                       resource_keys: list[str] | None, resume_policy: str,
                       operation_identity: dict[str, Any] | None) -> dict[str, Any]:
    from grabowski_command_identity import argv_sha256
    require(len(argv) == 6 and argv[-2] == "--apply", "invalid native release worker")
    image = json.loads(argv[-1])
    expected = task_argv(image)
    require(argv[1:] == expected[1:] and Path(argv[0]).resolve() == Path(expected[0]).resolve()
            and host == "heim-pc" and cwd == str(HOME)
            and resource_keys == keys() and resume_policy == "never"
            and operation_identity == identity(parameters_checked(image["parameters"]))
            and grant() == image["grant"], "native release launch scope or grant drift")
    return {"schema_version": 1, "kind": "grabowski.chronik_release_admission",
            "argv_sha256": argv_sha256(argv), "resource_keys": keys(),
            "preimage_sha256": digest(image), "grant": image["grant"]}


def existing_release(tasks: Any, operator: Any, p: dict[str, str],
                     operation_sha256: str) -> dict[str, Any] | None:
    """Only under the existing TaskStore mutation lock and durable-job gate."""
    from grabowski_command_identity import argv_sha256
    prior = tasks._latest_task_for_operation_identity(operation_sha256)
    if prior is None:
        return None
    launcher = json.loads(prior.get("launcher_json") or "{}")
    marker = launcher.get("chronik_release_admission")
    require(isinstance(marker, dict) and marker.get("schema_version") == 1
            and marker.get("kind") == "grabowski.chronik_release_admission",
            "operation identity occupied without native release admission; reconcile")
    argv = json.loads(prior["argv_json"])
    require(isinstance(argv, list) and len(argv) == 6 and argv[1:3] == ["-I", "-B"]
            and Path(argv[3]).name == "grabowski_chronik_outbox_release.py"
            and argv[-2] == "--apply" and argv_sha256(argv) == prior["argv_sha256"],
            "existing release argv mismatch; reconcile")
    image = json.loads(argv[-1])
    require(identity(parameters_checked(image["parameters"])) == identity(p)
            and marker["argv_sha256"] == prior["argv_sha256"]
            and marker["preimage_sha256"] == digest(image)
            and marker["grant"] == image["grant"]
            and marker["resource_keys"] == keys()
            and sorted(json.loads(prior["resource_keys_json"])) == keys()
            and prior["host"] == "heim-pc" and prior["resume_policy"] == "never",
            "existing release native admission drift; reconcile")
    operator._require_operator_mutation("durable_job", host="heim-pc", path=str(HOME),
                                        task_id=str(prior["task_id"]), owner_id=prior.get("lease_owner_id"))
    return {"operation": OPERATION, "status": "existing-task",
            "task": tasks.grabowski_task_status(str(prior["task_id"])),
            "readback": {"current": current(), "timers": timer_intent()},
            "does_not_establish": ["production acceptance", "retry authority", "cleanup authority"]}


def run(operator: Any, parameters: dict[str, str]) -> dict[str, Any]:
    """Only invoked after the native operation ingress has admitted the owner."""
    p = parameters_checked(parameters)
    grant()
    operator._require_operator_mutation("terminal_execute", host="heim-pc", path=str(HOME))
    # TaskStore lookup and its existing mutation lock may initialize or repair
    # state. Admit the actual durable-job effect before either is opened.
    operator._require_operator_mutation("durable_job", host="heim-pc", path=str(HOME))
    import grabowski_tasks as tasks
    normalized = tasks._normalize_task_operation_identity(identity(p), cwd=str(HOME))
    operation_sha256 = normalized["operation_identity_sha256"]
    with tasks._task_mutation_lock():
        prior = existing_release(tasks, operator, p, operation_sha256)
        if prior is not None:
            return prior
    if p["expected_current"] == p["target_revision"]:
        require(current()["target"] == "releases/" + p["target_revision"], "unexpected active release")
        return {"operation": OPERATION, "status": "no-change", "task_started": False}
    image, _, _, _ = preimage(p)
    for key in keys():
        operator._require_operator_mutation("resource_lease", host="heim-pc",
                                           path=key[5:] if key.startswith("path:") else None)
    # Release the global lock during read-only preflight. Recheck under the
    # same reentrant native lock used by task_start to exclude a racing generic
    # identity claimant. No unadmitted predecessor is adopted or overwritten.
    with tasks._task_mutation_lock():
        prior = existing_release(tasks, operator, p, operation_sha256)
        if prior is not None:
            return prior
        result = tasks.grabowski_task_start(
            host="heim-pc", cwd=str(HOME), argv=task_argv(image), runtime_seconds=600,
            resource_keys=keys(), resume_policy="never", operation_identity=identity(p),
            chronik_outbox=True, chronik_operation="deploy", chronik_component="chronik-outbox-runtime",
            chronik_bureau_task_id=BUREAU_TASK, _chronik_release_authorized=True,
        )
    return {"operation": OPERATION, "status": "task-dispatched",
            "launch_preimage_sha256": digest(image), "task": result["task"],
            "does_not_establish": ["activation completion", "production acceptance"]}


# --- Automatic convergence tick -------------------------------------------
# One parameterless, idempotent step from "protected main moved" towards the
# existing release path above. It only chains the two native transitions that
# agents used to trigger by hand (isolated compatibility task, then run()).
# Grant, admission, leases, rollback and the release worker stay unchanged.
CONVERGE_OPERATION = "native-chronik-outbox-converge"
COMPATIBILITY_RUNTIME_SECONDS = 480
ALERT_PRODUCER = "chronik-release"


class Deferred(Exception):
    def __init__(self, reason_code: str, **facts: Any) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code
        self.facts = facts


def converge_plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    require(not parameters, "Chronik convergence accepts no parameters")
    return {
        "operation": CONVERGE_OPERATION,
        "description": "One automatic tick: when protected main differs from the active "
        "Chronik outbox release, dispatch the isolated compatibility task or, once it "
        "passed, the existing native release operation.",
        "parameter_names": [], "typed_builtin": True, "effect": "application_release",
        "steps": ["read protected main and the active release; equal -> no-change",
                  "defer on held Chronik leases or a dirty source checkout",
                  "fetch protected main into the source checkout if absent and verify checks",
                  "find or start the native compatibility task for the exact export/interpreter",
                  "after a captured passed compatibility receipt, call the existing release run()"],
        "statuses": ["no-change", "deferred", "compatibility-dispatched", "compatibility-pending",
                     "compatibility-failed", "release-dispatched", "existing-task",
                     "release-failed", "release-blocked"],
        "rollback": "Unchanged: the existing release task restores the prior release on failure. "
                    "A failed compatibility or release task is never retried until main changes.",
        "does_not_establish": ["production import acceptance", "retry authority",
                               "new authorization"],
    }


def protected_main() -> str:
    branch = gh("repos/heimgewebe/chronik/branches/main")
    target = (branch.get("commit") or {}).get("sha")
    require(branch.get("protected") is True and isinstance(target, str)
            and SHA40.fullmatch(target), "protected Chronik main unavailable")
    return target


def held_leases() -> list[str]:
    """Read-only probe: Chronik release resources currently leased by anyone."""
    path = STATE / "grabowski/resources.sqlite3"
    if not path.exists():
        return []
    wanted = set(keys())
    with db(path) as c:
        rows = c.execute("SELECT resource_key FROM leases WHERE expires_at_unix>?",
                         (time.time(),)).fetchall()
    return sorted({row["resource_key"] for row in rows} & wanted)


def has_commit(revision: str) -> bool:
    try:
        return git("cat-file", "-t", revision).strip() == b"commit"
    except ReleaseError:
        return False


def missing_source_refs(target: str) -> list[tuple[str, str]]:
    """Refspecs source() needs locally: protected main and, for a squash merge
    whose required checks exist only on the reviewed PR head, that head."""
    wanted = []
    if not has_commit(target):
        wanted.append(("+refs/heads/main:refs/remotes/origin/main", target))
    for pr in gh(f"repos/heimgewebe/chronik/commits/{target}/pulls"):
        head = (pr.get("head") or {}).get("sha")
        number = pr.get("number")
        if (pr.get("merge_commit_sha") == target and pr.get("merged_at")
                and (pr.get("base") or {}).get("ref") == "main"
                and ((pr.get("head") or {}).get("repo") or {}).get("full_name") == "heimgewebe/chronik"
                and isinstance(head, str) and SHA40.fullmatch(head)
                and type(number) is int and number > 0 and not has_commit(head)):
            wanted.append((f"+refs/pull/{number}/head:refs/remotes/origin/pr/{number}", head))
    return wanted


def ensure_source(target: str, *, fetch: bool, gate: Any = None) -> None:
    if git("status", "--porcelain").strip():
        raise Deferred("source_dirty")
    wanted = missing_source_refs(target)
    if not wanted:
        return
    if not fetch:
        raise Deferred("source_fetch_required")
    if gate is not None:
        try:
            gate()
        except PermissionError as exc:
            # An explicit repository/path blockade stops the automatic fetch.
            raise Deferred("repository_blocked") from exc
    # Only remote-tracking refs and objects change; never the worktree.
    for refspec, _ in wanted:
        command("git", "-C", str(REPO), "fetch", "--quiet", "--no-tags", "origin",
                refspec, timeout=120)
    require(all(has_commit(revision) for _, revision in wanted),
            "fetched Chronik refs do not contain the reviewed revisions")


def cancelled_after(tasks: Any, identity_value: dict[str, Any],
                    prior: dict[str, Any] | None) -> str | None:
    """A cancelled task for this identity newer than ``prior`` is a stop.

    The TaskStore identity lookup ignores cancelled tasks; without this check a
    cancelled automatic task would simply be started again on the next tick.
    """
    normalized = tasks._normalize_task_operation_identity(identity_value, cwd=str(HOME))
    with tasks._database_connection() as connection:
        row = connection.execute(
            "SELECT task_id,created_at_unix FROM tasks WHERE launcher_json IS NOT NULL "
            "AND json_valid(launcher_json) "
            "AND json_extract(launcher_json, '$.operation_identity.operation_identity_sha256')=? "
            "AND state='cancelled' ORDER BY created_at_unix DESC, rowid DESC LIMIT 1",
            (normalized["operation_identity_sha256"],),
        ).fetchone()
    if row is None:
        return None
    if prior is not None and int(row[1]) < int(prior["created_at_unix"]):
        return None
    return str(row[0])


def converge_alert(status: str, target: str, task_id: str | None) -> bool:
    """One deduplicated ntfy alert per (status, target, task) via the existing outbox."""
    try:
        import grabowski_alert_outbox as alert_outbox
        alert_outbox.enqueue_and_schedule(
            event_class="blocked_operation", producer=ALERT_PRODUCER,
            correlation_key=CONVERGE_OPERATION + ":" + target,
            deduplication_key=":".join((status, target, task_id or "-")),
            subject="chronik-release",
            fields={"outcome": status, "target": target[:12], "task": task_id or "none"},
        )
        return True
    except Exception:
        # Alerting must never change the convergence result.
        return False


def _task_state(task: Any) -> str | None:
    if isinstance(task, dict):
        state = task.get("state")
        if isinstance(state, str):
            return state
        return _task_state(task.get("task"))
    return None


def prior_worker(record: dict[str, Any]) -> Path | None:
    try:
        argv = json.loads(record.get("argv_json") or "[]")
        return Path(argv[3]).resolve()
    except (ValueError, TypeError, IndexError, OSError):
        return None


def converge(operator: Any, parameters: dict[str, str] | None = None,
             *, dry_run: bool = False) -> dict[str, Any]:
    """Only invoked after the native operation ingress has admitted the owner.

    ``dry_run`` is a local diagnostic: it never fetches, starts a task or
    calls run(); it reports the transition a real tick would take.
    """
    converge_plan(parameters)
    grant()
    operator._require_operator_mutation("terminal_execute", host="heim-pc", path=str(HOME))
    require(command("hostname").strip() == b"heim-pc", "wrong Chronik host")
    active = current()["target"].split("/", 1)[1]
    target = protected_main()
    base = {"operation": CONVERGE_OPERATION, "current_revision": active,
            "target_revision": target, "dry_run": dry_run,
            "does_not_establish": ["production import acceptance", "retry authority"]}

    def result(status: str, **facts: Any) -> dict[str, Any]:
        return {**base, "status": status, **facts}

    def failed(status: str, task_id: str | None, **facts: Any) -> dict[str, Any]:
        alerted = False if dry_run else converge_alert(status, target, task_id)
        return result(status, task_id=task_id, alert_enqueued=alerted, **facts)

    if active == target:
        return result("no-change")
    try:
        busy = held_leases()
        if busy:
            raise Deferred("resources_busy", resource_keys=busy)
        ensure_source(target, fetch=not dry_run, gate=lambda: operator._require_operator_mutation(
            "terminal_execute", host="heim-pc", path=str(REPO), repo=str(REPO)))
        try:
            source({"target_revision": target, "compatible_revision": target})
        except ReleaseError as exc:
            # Typically required checks on the fresh merge commit still run.
            raise Deferred("source_not_ready", detail=str(exc)) from exc
    except Deferred as exc:
        return result("deferred", reason_code=exc.reason_code, **exc.facts)

    raw, _ = archive(target)
    build = interpreter()
    export_sha256 = sha(raw)
    compat_identity = compatibility_identity(target, export_sha256, build)
    operator._require_operator_mutation("durable_job", host="heim-pc", path=str(HOME))
    import grabowski_tasks as tasks
    normalized = tasks._normalize_task_operation_identity(compat_identity, cwd=str(HOME))
    prior = tasks._latest_task_for_operation_identity(normalized["operation_identity_sha256"])

    def dispatch_compatibility(reason: str) -> dict[str, Any]:
        cancelled = cancelled_after(tasks, compat_identity, prior)
        if cancelled is not None:
            return result("deferred", reason_code="compatibility_cancelled", task_id=cancelled)
        if dry_run:
            return result("compatibility-dispatched", would_start=True, reason=reason)
        started = tasks.grabowski_task_start(
            host="heim-pc", cwd=str(HOME),
            argv=compatibility_argv(target, export_sha256, digest(build)),
            runtime_seconds=COMPATIBILITY_RUNTIME_SECONDS, resume_policy="never",
            resource_keys=[], operation_identity=compat_identity,
        )
        task = started.get("task") if isinstance(started, dict) else None
        task_id = task.get("task_id") if isinstance(task, dict) else None
        if prior is not None and task_id == prior["task_id"]:
            # Still inside the TaskStore reuse window of a stale success.
            return result("deferred", reason_code="compatibility_reuse_window", task_id=task_id)
        return result("compatibility-dispatched", task_id=task_id, reason=reason)

    if prior is None:
        return dispatch_compatibility("absent")
    task_id = str(prior["task_id"])
    state = str(prior["state"])
    if state in tasks.TASK_STATE_PROJECTIONS["active"]:
        return result("compatibility-pending", task_id=task_id, task_state=state)
    if state != "completed":
        # No retry: resume_policy=never and the identity changes with main.
        return failed("compatibility-failed", task_id, task_state=state)
    p = {"expected_current": active, "target_revision": target, "compatible_revision": target,
         "compatibility_evidence_sha256": str(prior.get("lifecycle_receipt_sha256") or ""),
         "compatibility_task_id": task_id}
    try:
        parameters_checked(p)
        compatibility_binding(p)
    except ReleaseError:
        # Re-test only when the Grabowski release worker changed since the test
        # passed; any other invalid evidence would loop and needs a human.
        if prior_worker(prior) != Path(__file__).resolve():
            return dispatch_compatibility("stale-evidence")
        return failed("compatibility-failed", task_id, task_state=state,
                      reason_code="compatibility_evidence_invalid")
    release_identity = tasks._normalize_task_operation_identity(identity(p), cwd=str(HOME))
    cancelled = cancelled_after(tasks, identity(p), tasks._latest_task_for_operation_identity(
        release_identity["operation_identity_sha256"]))
    if cancelled is not None:
        # A cancelled release for this exact old->new transition stays stopped.
        return result("deferred", reason_code="release_cancelled", task_id=cancelled)
    if dry_run:
        return result("release-dispatched", would_start=True, compatibility_task_id=task_id)
    try:
        released = run(operator, p)
    except ReleaseError as exc:
        return failed("release-blocked", task_id, detail=str(exc))
    if released.get("status") == "task-dispatched":
        task = released.get("task") or {}
        return result("release-dispatched", compatibility_task_id=task_id,
                      task_id=task.get("task_id") if isinstance(task, dict) else None)
    if released.get("status") == "existing-task":
        task = released.get("task") or {}
        release_task = task.get("task_id") if isinstance(task, dict) else None
        release_state = _task_state(task)
        if release_state in tasks.TASK_STATE_PROJECTIONS["attention"]:
            return failed("release-failed", release_task, task_state=release_state)
        return result("existing-task", task_id=release_task, task_state=release_state)
    return result(str(released.get("status") or "unknown"))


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
    expected_admission = admission_for_task(argv, host=row["host"], cwd=row["cwd"],
        resource_keys=sorted(json.loads(row["resource_keys_json"])),
        resume_policy=row["resume_policy"], operation_identity=identity(image["parameters"]))
    require(launcher.get("chronik_release_admission") == expected_admission,
            "server-owned native release admission absent")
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
    return {"task_id": task_id, "unit": unit, "argv_sha256": row["argv_sha256"],
            "admission": expected_admission, "leases": leases}


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_observation(task_id: str, raw: bytes) -> None:
    """Acknowledge the exact line in the existing capture file before effects.

    The native capture process owns stdout.log. The worker does not create,
    append or replace a receipt file. It waits for the captured bytes and
    fsyncs that same open descriptor and directory, or refuses the effect.
    """
    deadline = time.monotonic() + 5
    with os.fdopen(open_task_output(task_id), "rb") as f:
        while True:
            payload = os.pread(f.fileno(), 8 * 1024 * 1024 + 1, 0)
            require(len(payload) <= 8 * 1024 * 1024, "managed output size exceeded")
            if raw in payload.splitlines(keepends=True):
                os.fsync(f.fileno())
                st = os.fstat(f.fileno())
                path = task_output_path(task_id)
                observed = path.lstat()
                require((st.st_dev, st.st_ino) == (observed.st_dev, observed.st_ino),
                        "managed output identity changed")
                fsync_dir(path.parent)
                fsync_dir(path.parent.parent)
                return
            require(time.monotonic() < deadline, "native observation not durably captured")
            time.sleep(0.02)


def emit(phase: str, *, durable_task_id: str | None = None, **facts: Any) -> None:
    line = canonical({"schema_version": 1, "kind": "grabowski.chronik_release_task_observation",
                      "phase": phase, "observed_at_unix_ns": time.time_ns(), **facts})
    print(line, flush=True)
    if durable_task_id is not None:
        sync_observation(durable_task_id, (line + "\n").encode("utf-8"))


def rename_linux(source: Path, target: Path, flags: int) -> None:
    # Linux native renameat2: NOREPLACE for the new release directory;
    # EXCHANGE for the symlink transaction, preserving the displaced entry.
    # No unsafe fallback to unconditional replace on unsupported filesystems.
    fn = ctypes.CDLL(None, use_errno=True).renameat2
    fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    fn.restype = ctypes.c_int
    if fn(-100, os.fsencode(source), -100, os.fsencode(target), flags) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def entry_identity(path: Path) -> dict[str, int]:
    st = path.lstat()
    return {"device": st.st_dev, "inode": st.st_ino, "type": stat.S_IFMT(st.st_mode)}


def stage(image: dict[str, Any], raw: bytes, files: dict[str, Any], task_id: str) -> Path:
    parent = ROOT / "releases"
    target = parent / image["parameters"]["target_revision"]
    staging = parent / (".stage-" + task_id)
    require(not os.path.lexists(target) and not os.path.lexists(staging),
            "candidate or staging path already present; reconcile original task")
    emit("stage-intent", durable_task_id=task_id, staging=str(staging), target=str(target),
         archive_sha256=sha(raw))
    staging.mkdir(mode=stat.S_IMODE((ROOT / image["current"]["target"]).stat().st_mode))
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        t.extractall(staging, filter="data")
    verify_export(staging, files, exact=True)
    for name in files:
        fd = os.open(staging / name, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    for folder in sorted({p for p in staging.rglob("*") if p.is_dir()},
                         key=lambda x: -len(x.parts)):
        fsync_dir(folder)
    fsync_dir(staging)
    staged = entry_identity(staging)
    emit("stage-publish-intent", durable_task_id=task_id, staging=str(staging),
         target=str(target), identity=staged)
    rename_linux(staging, target, 1)
    fsync_dir(parent)
    require(entry_identity(target) == staged, "staged release identity changed")
    emit("staged", durable_task_id=task_id, target=str(target), identity=staged,
         archive_sha256=sha(raw), files=len(files))
    return target


def pending_jobs() -> list[str]:
    raw = command("systemctl", "--user", "list-jobs", "--no-legend", "--plain", "--no-pager").decode()
    return [fields[1] for line in raw.splitlines() if len(fields := line.split()) >= 2
            and fields[0].isdigit() and fields[1] in UNITS]


def quiescent(rows: dict[str, dict[str, str]], names: tuple[str, ...]) -> bool:
    return set(rows) == set(names) and all(row.get("ActiveState") == "inactive"
        and (name not in SERVICES or row.get("MainPID") == "0")
        for name, row in rows.items())


def wait_consumers() -> None:
    deadline = time.monotonic() + 25
    while True:
        if quiescent(states(SERVICES), SERVICES) and not pending_jobs():
            return
        require(time.monotonic() < deadline, "consumer did not finish naturally")
        time.sleep(0.2)


def scoped_consumer_pids() -> list[int]:
    # Only process directory/executable identities, never arbitrary argv,
    # environment or open credential files. Supported operators use the
    # existing writer lock and resource leases; arbitrary out-of-band same-UID
    # execution is not proven absent by this bounded observation.
    found = []
    for p in Path("/proc").iterdir():
        if not p.name.isdigit() or int(p.name) == os.getpid():
            continue
        try:
            if p.stat().st_uid != os.getuid():
                continue
            paths = ((p / name).resolve(strict=True) for name in ("cwd", "exe"))
            if any(path.is_relative_to(ROOT) or path.is_relative_to(REPO) for path in paths):
                found.append(int(p.name))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return found


def ledgers() -> dict[str, Any]:
    return {name: hash_file(STATE / "chronik/data" / name)
            for name in ("agent.ledger.jsonl", "knowledge.ledger.jsonl")}


def timer_policy(intent: dict[str, Any]) -> dict[str, Any]:
    return {u: {k: v for k, v in state.items() if k in {"ActiveState", "UnitFileState"}}
            for u, state in intent.items()}


def timer_effect(image: dict[str, Any], name: str, action: str,
                 before: dict[str, str], task_id: str,
                 exposure: dict[str, bool] | None = None) -> tuple[dict[str, str], dict[str, Any]]:
    """One native synchronous job, with a generation bound to its dispatch."""
    require(name in TIMERS and action in {"stop", "start"}, "invalid timer transition")
    binding = task_binding(image)
    require(unit_hashes() == image["units"] and name not in pending_jobs()
            and timer_intent()[name] == before, "timer preimage or pending job changed")
    emit("timer-" + action + "-intent", durable_task_id=task_id, unit=name,
         before=before, binding=binding)
    # Durable capture can block. Recheck immediately afterwards, including
    # leases, exact unit identity and generation before dispatch.
    task_binding(image)
    require(unit_hashes() == image["units"] and name not in pending_jobs()
            and timer_intent()[name] == before, "timer generation changed after durable intent")
    lower = time.monotonic_ns() // 1000
    if action == "start":
        require(exposure is not None, "missing exposure boundary")
        exposure["possible"] = True
    # --show-transaction exposes the native anchor job identity. The default
    # blocking call waits for completion. Never replace an unrelated job.
    outcome = subprocess.run(
        ["systemctl", "--user", "--no-ask-password", "--job-mode=fail",
         "--show-transaction", action, name],
        cwd=HOME, env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"},
        capture_output=True, timeout=20,
    )
    require(outcome.returncode == 0, "native timer job failed or uncertain")
    output = (outcome.stdout + b"\n" + outcome.stderr).decode("utf-8", "replace")
    matches = re.findall(r"^Enqueued anchor job ([1-9][0-9]*) "
                         + re.escape(name + "/" + action) + r"\.$", output, re.MULTILINE)
    require(len(matches) == 1, "native timer anchor job not established")
    observed = timer_intent()[name]
    upper = time.monotonic_ns() // 1000
    wanted = "inactive" if action == "stop" else "active"
    entered = ("InactiveEnterTimestampMonotonic" if action == "stop"
               else "ActiveEnterTimestampMonotonic")
    opposite = ("ActiveEnterTimestampMonotonic" if action == "stop"
                else "InactiveEnterTimestampMonotonic")
    require(observed["ActiveState"] == wanted and observed["UnitFileState"] == before["UnitFileState"]
            and observed[opposite] == before[opposite]
            and int(before[entered]) < int(observed[entered])
            and lower <= int(observed[entered]) <= upper
            and name not in pending_jobs() and unit_hashes() == image["units"],
            "timer job generation not attributable; reconcile")
    task_binding(image)
    return observed, {"job_id": int(matches[0]), "action": action,
                      "dispatch_monotonic_us": lower, "readback_monotonic_us": upper,
                      "returncode": 0}


def pause_timers(image: dict[str, Any], stopped: dict[str, Any], task_id: str) -> None:
    intent = image["timer_intent"]
    for name in TIMERS:
        binding = task_binding(image)
        require(unit_hashes() == image["units"] and name not in pending_jobs(),
                "unit or pending timer job changed before timer stop")
        actual = timer_intent()[name]
        require(actual == intent[name], "timer preimage changed")
        if actual["ActiveState"] == "inactive":
            continue
        observed, job = timer_effect(image, name, "stop", actual, task_id)
        emit("timer-stopped", durable_task_id=task_id, unit=name, stopped=observed, job=job)
        stopped[name] = observed
    wait_consumers()
    require(quiescent(states(TIMERS), TIMERS) and not pending_jobs(),
            "timer quiescence not established")


def restore_timers(image: dict[str, Any], stopped: dict[str, Any],
                   exposure: dict[str, bool], task_id: str) -> None:
    intent = image["timer_intent"]
    for name in TIMERS:
        if name not in stopped:
            continue
        require(timer_intent()[name] == stopped[name], "owned timer stop generation changed")
        actual, job = timer_effect(image, name, "start", stopped[name], task_id, exposure)
        require(timer_policy({name: actual}) == timer_policy({name: intent[name]}),
                "owned timer restoration incomplete")
        emit("timer-restored", durable_task_id=task_id, unit=name, actual=actual, job=job)
        del stopped[name]
    require(timer_policy(timer_intent()) == timer_policy(intent), "timer state restoration incomplete")


def lock_identity() -> dict[str, int]:
    path = STATE / "grabowski/chronik-outbox/.writer-compaction.lock"
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600,
            "existing writer lock identity invalid")
    return {"device": st.st_dev, "inode": st.st_ino}


def verify_fence(fd: int, expected: dict[str, int]) -> None:
    st = os.fstat(fd)
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
            and {"device": st.st_dev, "inode": st.st_ino} == expected == lock_identity(),
            "existing writer fence changed")
    # Same held open-file description. A different cooperating writer cannot
    # obtain this existing flock. All supported current writers use it.
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def lock_fd(expected: dict[str, int]) -> int:
    path = STATE / "grabowski/chronik-outbox/.writer-compaction.lock"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        verify_fence(fd, expected)
        return fd
    except BaseException:
        os.close(fd)
        raise


def link_identity(value: dict[str, Any]) -> dict[str, Any]:
    return {k: value[k] for k in ("device", "inode", "target")}


def replace_current(expected: dict[str, Any], target: str, task_id: str,
                    attempt: dict[str, Any], *, fd: int, fence: dict[str, int],
                    phase: str, guard: Any) -> dict[str, Any]:
    verify_fence(fd, fence)
    require(current() == expected, "current preimage changed")
    temp = ROOT / "releases" / (".current-" + task_id + "-" + phase)
    os.symlink(target, temp)
    candidate = link_state(temp)
    attempt["candidate"] = link_identity(candidate)
    attempt["temporary_link"] = str(temp)
    emit("link-exchange-intent", durable_task_id=task_id, phase_name=phase,
         expected=expected, candidate=candidate, temporary_link=str(temp))
    # Revalidate the actual quiescence, leases and fence at the effect edge.
    guard()
    verify_fence(fd, fence)
    require(current() == expected, "current preimage changed before switch")
    rename_linux(temp, ROOT / "current", 2)
    fsync_dir(ROOT)
    fsync_dir(temp.parent)
    observed = current()
    displaced = entry_identity(temp)
    require(link_identity(observed) == attempt["candidate"], "current readback mismatch")
    attempt["postimage"] = observed
    try:
        matches = link_identity(link_state(temp)) == link_identity(expected)
    except (OSError, ReleaseError):
        matches = False
    if not matches:
        # EXCHANGE never destroys a foreign entry, even for an out-of-band
        # writer violating the shared fence. Restore only the exact displaced
        # entry while the new link is still ours; otherwise preserve both.
        emit("foreign-preimage-preserved", durable_task_id=task_id,
             displaced=displaced, temporary_link=str(temp))
        guard()
        verify_fence(fd, fence)
        require(current() == observed and entry_identity(temp) == displaced,
                "foreign preimage changed; preserve both entries for reconciliation")
        rename_linux(temp, ROOT / "current", 2)
        fsync_dir(ROOT)
        fsync_dir(temp.parent)
        require(entry_identity(ROOT / "current") == displaced,
                "foreign preimage restoration uncertain")
        emit("foreign-preimage-restored", durable_task_id=task_id, displaced=displaced)
        raise ReleaseError("foreign current preimage; release not accepted")
    emit("link-exchanged", durable_task_id=task_id, phase_name=phase,
         current=observed, displaced=displaced, temporary_link=str(temp))
    # Only the exact displaced old link, not its release directory.
    require(link_identity(link_state(temp)) == link_identity(expected), "displaced link drifted")
    temp.unlink()
    fsync_dir(temp.parent)
    return observed


def verify_quiescent(image: dict[str, Any], fd: int) -> dict[str, Any]:
    verify_fence(fd, image["writer_lock"])
    binding = task_binding(image)
    require(unit_hashes() == image["units"] and interpreter() == image["interpreter"],
            "unit/interpreter drift")
    require(not scoped_consumer_pids(), "scoped consumer activity overlaps release")
    timers, consumers = states(TIMERS), states(SERVICES)
    require(quiescent(timers, TIMERS) and quiescent(consumers, SERVICES)
            and not pending_jobs(), "timer or consumer quiescence lost")
    return {**binding, "timer_states": timers, "consumer_states": consumers}


def apply(image: dict[str, Any]) -> None:
    p = parameters_checked(image["parameters"])
    binding = task_binding(image)
    task_id = binding["task_id"]
    observed, raw, files, oldfiles = preimage(p)
    require(observed == image, "launch preimage changed")
    emit("preflight", durable_task_id=task_id, binding=binding, preimage=image,
         preimage_sha256=digest(image))
    target = stage(image, raw, files, task_id)
    attempt: dict[str, Any] = {}
    stopped: dict[str, Any] = {}
    exposure = {"possible": False}
    ledger_before = None
    switched = None
    fd = None
    try:
        require(timer_intent() == image["timer_intent"] and unit_hashes() == image["units"]
                and current() == image["current"], "pre-coordination drift")
        pause_timers(image, stopped, task_id)
        fd = lock_fd(image["writer_lock"])
        binding = verify_quiescent(image, fd)
        require(current() == image["current"], "current preimage changed")
        branch = gh("repos/heimgewebe/chronik/branches/main")
        require(branch.get("protected") is True and branch["commit"]["sha"] == p["target_revision"],
                "protected source changed before switch")
        ledger_before = ledgers()
        binding = verify_quiescent(image, fd)
        require(current() == image["current"], "current preimage changed before switch")
        emit("before-switch", durable_task_id=task_id, binding=binding, current=image["current"],
             units=image["units"], ledger=ledger_before, writer_lock=image["writer_lock"])
        switched = replace_current(image["current"], "releases/" + p["target_revision"],
            task_id, attempt, fd=fd, fence=image["writer_lock"], phase="activate",
            guard=lambda: verify_quiescent(image, fd))
        verify_export(target, files, exact=True)
        verify_export(ROOT / image["current"]["target"], oldfiles)
        require(unit_hashes() == image["units"] and interpreter() == image["interpreter"],
                "unit/interpreter drift after switch")
        require(ledgers() == ledger_before, "ledger changed across local switch")
        emit("switch-verified", durable_task_id=task_id, current=switched, ledger=ledger_before,
             archive_sha256=sha(raw), files=len(files))
        os.close(fd)
        fd = None
        restore_timers(image, stopped, exposure, task_id)
        require(current() == switched and unit_hashes() == image["units"]
                and interpreter() == image["interpreter"], "final release readback mismatch")
    except BaseException as exc:
        # No blind rollback after any timer-start request or foreign change.
        # If the existing output is unavailable, emit may itself fail; never
        # proceed with an unjournaled compensating effect.
        emit("failure", durable_task_id=task_id, error_type=type(exc).__name__,
             reason=str(exc) if isinstance(exc, ReleaseError) else "native execution error",
             consumer_exposure_possible=exposure["possible"], confirmed_stops=stopped)
        safe_restore = False
        try:
            if exposure["possible"]:
                emit("reconcile-required", durable_task_id=task_id,
                     reason="consumer exposure possible; no automatic rollback or repeated timer start")
            else:
                live = current()
                if live == image["current"]:
                    safe_restore = True
                elif ("candidate" in attempt and link_identity(live) == attempt["candidate"]
                      and ("postimage" not in attempt or live == attempt["postimage"])
                      and fd is not None and ledger_before is not None and ledgers() == ledger_before):
                    verify_quiescent(image, fd)
                    verify_export(ROOT / image["current"]["target"], oldfiles)
                    restored = replace_current(live, image["current"]["target"], task_id, {},
                        fd=fd, fence=image["writer_lock"], phase="rollback",
                        guard=lambda: verify_quiescent(image, fd))
                    emit("rollback", durable_task_id=task_id, current=restored)
                    safe_restore = True
                else:
                    emit("reconcile-required", durable_task_id=task_id,
                         reason="uncertain or foreign effect; preserve observed state")
        finally:
            if fd is not None:
                os.close(fd)
                fd = None
        if safe_restore:
            restore_timers(image, stopped, exposure, task_id)
        raise
    finally:
        if fd is not None:
            os.close(fd)
    emit("activated", durable_task_id=task_id, current=switched, timers=timer_intent(),
         units=image["units"], interpreter=image["interpreter"],
         rollback_target=image["current"]["target"],
         functional_acceptance="pending_regular_import_and_get")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    # The fixed immutable script is invoked with -I; use its own package
    # directory for the existing native command-identity module, never cwd.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if len(args) == 4 and args[0] == "--compatibility":
        try:
            compatibility(*args[1:])
        except Exception as exc:
            print("isolated compatibility failed: " + (str(exc) if isinstance(exc, ReleaseError)
                  else type(exc).__name__), file=sys.stderr)
            return 1
        return 0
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
