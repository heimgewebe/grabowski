"""Converge native Heim-PC *build* evidence through existing task ownership.

No activation, privilege, producer authentication or approval is established.
No new durable state: tasks own execution and the Heim-PC compiler owns receipts.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable
import uuid

import grabowski_resources as resources
import grabowski_tasks as tasks

OPERATION = "native-nix-build-receipt"
PREFLIGHT_OPERATION = "native-nix-day2-preflight"
STAGE_OPERATION = "native-nix-day2-stage"
DESCRIPTION = "Converge non-authorizing native Heim-PC build evidence for protected main."
_REV = re.compile(r"[0-9a-f]{40}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_MAX_JSON = 256 * 1024
_ACTIVE = frozenset({"launching", "running"})


class ReceiptInventoryError(RuntimeError):
    """Native receipt inventory cannot be safely reconciled automatically."""


def plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    if parameters not in (None, {}):
        raise ValueError("native build receipt operation takes no parameters")
    return {
        "name": OPERATION, "description": DESCRIPTION, "parameter_names": [],
        "effect": "unprivileged_build_and_receipt", "activation_authorized": False,
        "steps": ["observe protected main", "protected checkout sync if needed",
                  "reuse valid receipt or converge exact task",
                  "operator-entry producer projection if needed for a new build",
                  "compile and validate non-authorizing receipt"],
    }


def _result(status: str, revision: str, **fields: Any) -> dict[str, Any]:
    return {"operation": OPERATION, "status": status, "source_revision": revision,
            "success": status == "receipt_ready", "activation_authorized": False,
            "does_not_establish": ["producer_authenticity", "independent_provenance",
                                   "activation_authority", "production_rollout"],
            **fields}


def _command_output(result: dict[str, Any]) -> str:
    if (result.get("returncode") != 0 or result.get("timed_out")
            or result.get("stdout_truncated")):
        raise RuntimeError("native build evidence observation failed or was truncated")
    output = result.get("stdout")
    if not isinstance(output, str):
        raise RuntimeError("native build evidence observation has no text output")
    return output


def _protected_revision(operator: Any) -> str:
    revision = _command_output(operator.grabowski_github(
        ["api", "repos/heimgewebe/heim-pc/branches/main", "--jq", ".commit.sha"]
    )).strip()
    if not _REV.fullmatch(revision):
        raise RuntimeError("protected main observation is invalid")
    return revision


def _checkout_status(repo: Path) -> dict[str, Any]:
    import grabowski_read_surface as read_surface
    return read_surface.grabowski_git_status(str(repo), include_branch_preimage=True)


def _checkout_matches(operator: Any, repo: Path, revision: str) -> bool:
    status = _checkout_status(repo)
    lines = _command_output(status).splitlines()
    preimage = status.get("branch_preimage")
    return (isinstance(preimage, dict)
            and preimage.get("head_state") == "present"
            and preimage.get("branch") == "main"
            and preimage.get("head") == revision
            and preimage.get("operation_refs") == {}
            and lines in (["## main"], ["## main...origin/main"]))


def _sync_checkout(repo: Path, revision: str, *, project_producer: bool = False) -> dict[str, Any]:
    # The canonical protected-branch grip owns the lock, ref CAS, nonconflict,
    # fast-forward and unknown-outcome fences. Do not implement Git writes here.
    import grabowski_mcp as base

    status = _checkout_status(repo)
    lines = _command_output(status).splitlines()
    preimage = status.get("branch_preimage")
    if (not isinstance(preimage, dict)
            or preimage.get("head_state") != "present"
            or len(lines) != 1 or preimage.get("branch") != "main"
            or preimage.get("operation_refs") != {}
            or not isinstance(preimage.get("head"), str)
            or not _REV.fullmatch(preimage["head"])):
        return {"status": "blocked", "reason": "canonical checkout not clean main"}
    physical = preimage.get("physical_checkout")
    identity = physical.get("physical_identity_sha256") if isinstance(physical, dict) else None
    if not isinstance(identity, str) or not _SHA.fullmatch(identity):
        return {"status": "blocked", "reason": "canonical checkout identity unavailable"}
    parameters = {
        "repo": str(repo), "target_branch": "main",
        "expected_local_head": preimage["head"], "expected_remote_head": revision,
        "expected_physical_identity_sha256": identity,
        "confirmation": "apply-protected-post-merge-sync",
    }
    if project_producer:
        parameters["lifecycle"] = "heim-pc-operator-entry"
    return base.grip_run("post-merge-sync-apply", parameters, allow_mutation=True)


def _assert_source(operator: Any, repo: Path, revision: str) -> None:
    if _protected_revision(operator) != revision or not _checkout_matches(operator, repo, revision):
        raise RuntimeError("protected source changed during receipt convergence")


def _json_bytes(raw: bytes) -> dict[str, Any]:
    if len(raw) > _MAX_JSON:
        raise ValueError("native receipt JSON exceeds bounded size")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("native receipt JSON must be an object")
    return value


def _read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_JSON:
            raise ValueError("native receipt is not a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(_MAX_JSON + 1)
        if len(raw) > _MAX_JSON:
            raise ValueError("native receipt exceeds bounded size")
        return raw
    finally:
        os.close(fd)


def _subprocess_environment(repo: Path) -> dict[str, str]:
    # The producer itself pins Nix/Git to the active immutable system tools.
    # Do not expose server credentials or Python injection variables to source scripts.
    return {"HOME": str(repo.parent.parent),
            "PATH": os.environ.get("PATH", "/run/current-system/sw/bin"),
            "LANG": "C", "LC_ALL": "C"}


def _compiler(repo: Path, *arguments: str) -> bytes:
    outcome = subprocess.run(
        [sys.executable, "-I", str(repo / "scripts/managed_nix.py"), *arguments],
        cwd=repo, env=_subprocess_environment(repo), capture_output=True, timeout=30, check=False,
    )
    if outcome.returncode != 0:
        raise RuntimeError("existing managed_nix compiler rejected build evidence")
    _json_bytes(outcome.stdout)
    return outcome.stdout


def _root_matches(receipt: dict[str, Any]) -> bool:
    native = receipt["native_evidence"]["native_receipt"]
    closure = native["closure"]
    try:
        return (Path(closure["gc_root"]).resolve(strict=True)
                == Path(receipt["system_closure"])
                == Path(closure["system_closure"]))
    except (OSError, RuntimeError):
        return False


def _validated(repo: Path, path: Path, revision: str) -> tuple[dict[str, Any], str]:
    raw = _read(path)
    digest = hashlib.sha256(raw).hexdigest()
    receipt = _json_bytes(raw)
    if (path.name != "day2-" + digest + ".json"
            or receipt.get("source_revision") != revision
            or receipt.get("profile") != "native-nix"
            or receipt.get("activation_authorized") is not False):
        raise ValueError("canonical native receipt identity is inconsistent")
    if _json_bytes(_compiler(repo, "validate-build-receipt", str(path))) != receipt:
        raise ValueError("canonical native receipt changed during validation")
    if _read(path) != raw:
        raise ValueError("canonical native receipt changed during readback")
    if not _root_matches(receipt):
        raise RuntimeError("canonical native receipt GC root is no longer realized")
    return receipt, digest


def _existing(repo: Path, receipts: Path, revision: str) -> tuple[Path, dict[str, Any], str] | None:
    if receipts.is_symlink():
        raise ReceiptInventoryError("native receipts directory is not canonical")
    if not receipts.exists():
        return None
    if not receipts.is_dir():
        raise ReceiptInventoryError("native receipts directory is not canonical")
    candidates = []
    for path in sorted(receipts.glob("day2-*.json")):
        try:
            receipt = _json_bytes(_read(path))
        except (OSError, ValueError) as exc:
            raise ReceiptInventoryError("unreadable canonical receipt: " + path.name) from exc
        if receipt.get("source_revision") != revision:
            continue
        try:
            checked, digest = _validated(repo, path, revision)
        except (OSError, ValueError, RuntimeError) as exc:
            raise ReceiptInventoryError(
                "invalid current native receipt: " + path.name + ": " + str(exc)
            ) from exc
        candidates.append((path, checked, digest))
    if not candidates:
        return None
    if len({item[1]["system_closure"] for item in candidates}) != 1:
        raise ReceiptInventoryError("conflicting canonical receipts for protected revision")
    return candidates[0]


def _task_command(home: Path, revision: str) -> tuple[list[str], list[str]]:
    producer_root = home / ".local/lib/heim-pc/managed-build"
    repo = home / "repos/heim-pc"
    state = home / ".local/state/heim-pc/managed-builds/native-nix"
    argv = ["python3", str(producer_root / "scripts/managed_build.py"), "native-nix",
            "--repo", str(repo), "--revision", revision, "--ref", "refs/heads/main"]
    keys = sorted("path:" + str(path) for path in (producer_root, repo, state))
    return argv, keys


def _producer_matches(home: Path, repo: Path) -> bool:
    # These are the three existing install_operator_entry managed-build targets.
    # An unchanged operator-entry contract alone cannot prove producer freshness.
    installed = home / ".local/lib/heim-pc/managed-build"
    for relative in ("scripts/managed_build.py", "scripts/storage_inventory.py",
                     "config/managed-build.v1.json"):
        source, target = repo / relative, installed / relative
        try:
            if source.resolve(strict=True) != source or target.resolve(strict=True) != target:
                return False
            if _read(source) != _read(target):
                return False
        except (OSError, ValueError, RuntimeError):
            return False
    return True


def _producer_plan(repo: Path, receipts: Path, argv: list[str], revision: str) -> dict[str, Any]:
    # The existing producer owns the checkout-dependent identity. A prior
    # producer receipt with no origin task must not be "recovered" by relaunching
    # a readback task whose leases cannot cover the original build timestamps.
    # -I would remove the script directory needed by the producer sibling import.
    # Ignore environment Python settings and user site while retaining that directory.
    outcome = subprocess.run([argv[0], "-E", "-s", "-B", *argv[1:], "--dry-run"], cwd=repo,
                             env=_subprocess_environment(repo), capture_output=True,
                             timeout=30, check=False)
    if outcome.returncode not in (0, 3):
        raise RuntimeError("native producer dry-run failed")
    value = _json_bytes(outcome.stdout)
    identity = value.get("identity_sha256")
    if (value.get("kind") != "heim_pc.native_nix_build_plan"
            or value.get("source_revision") != revision
            or value.get("repository_root") != str(repo)
            or not isinstance(identity, str) or not _SHA.fullmatch(identity)
            or value.get("receipt") != str(receipts / (identity + ".json"))
            or value.get("active_fence") != str(receipts.parent / "active.json")
            or type(value.get("blocked")) is not bool
            or value["blocked"] != (outcome.returncode == 3)):
        raise ValueError("native producer dry-run identity is inconsistent")
    return value


def _matching_task(argv: list[str], keys: list[str]) -> dict[str, Any] | None:
    # Query the existing task owner's coherent snapshot; no alternate task store.
    digest = tasks._sha256_json(argv)
    with tasks._task_readonly_snapshot() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE host=? AND argv_sha256=? "
            "ORDER BY created_at_unix DESC, rowid DESC", ("heim-pc", digest),
        ).fetchall()
    for row in rows:
        record = dict(row)
        if (json.loads(record["argv_json"]) == argv
                and tasks._record_resource_keys(record) == keys
                and tasks._execution_backend(record) == "systemd-user"
                and tasks._systemd_scope(record) == "user"):
            return tasks._public(record)
    return None


def _lifecycle_bytes(task: dict[str, Any]) -> bytes:
    task_id = task["task_id"]
    digest = task.get("lifecycle_receipt_sha256")
    if not re.fullmatch(r"[0-9a-f]{24}", task_id) or not isinstance(digest, str) or not _SHA.fullmatch(digest):
        raise ValueError("terminal task has no bound lifecycle receipt")
    for name in (task_id + ".lifecycle.json", task_id + ".json"):
        path = tasks.TASK_OUTCOMES_DIR / name
        try:
            raw = _read(path)
            lifecycle = _json_bytes(raw)
        except (FileNotFoundError, ValueError):
            continue
        if lifecycle.get("receipt_sha256") == digest:
            if (lifecycle.get("kind") != "grabowski_task_lifecycle_receipt"
                    or lifecycle.get("task_id") != task_id
                    or lifecycle.get("attempt") != task["attempt"]
                    or tasks._sha256_json({k: v for k, v in lifecycle.items()
                                            if k != "receipt_sha256"}) != digest):
                raise ValueError("terminal lifecycle receipt identity is inconsistent")
            return raw
    raise RuntimeError("bound terminal lifecycle receipt is missing")


def _publish(receipts: Path, raw: bytes, *, staging_sha256: str | None = None,
             promotion_sha256: str | None = None) -> Path:
    digest = hashlib.sha256(raw).hexdigest()
    if staging_sha256 is not None and promotion_sha256 is not None:
        raise ValueError("ambiguous native receipt kind")
    if staging_sha256 is None and promotion_sha256 is None:
        target = receipts / ("day2-" + digest + ".json")
    else:
        kind, identity = (("staging", staging_sha256) if staging_sha256 is not None
                          else ("promotion", promotion_sha256))
        if not isinstance(identity, str) or not _SHA.fullmatch(identity):
            raise ValueError("invalid native " + kind + " receipt identity")
        target = receipts / (kind + "-" + identity + ".json")
    return _publish_exact(target, raw)


def _publish_exact(target: Path, raw: bytes, *, exclusive: bool = False) -> Path:
    receipts = target.parent
    fd, temporary = tempfile.mkstemp(prefix=".day2-", dir=receipts)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            if exclusive or _read(target) != raw:
                raise RuntimeError("conflicting content-addressed native receipt")
        dirfd = os.open(receipts, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        return target
    finally:
        os.unlink(temporary)


def _finalize(operator: Any, repo: Path, receipts: Path, revision: str,
              task: dict[str, Any]) -> tuple[Path, dict[str, Any], str, bool]:
    # The origin task's historical leases are evidence, not live write authority.
    # Take fresh short leases for the compiler source and shared native state.
    paths = (repo, receipts.parent)
    for path in paths:
        operator._require_operator_mutation(
            "resource_lease", path=str(path), repo=str(repo), host="heim-pc")
    keys = sorted("path:" + str(path) for path in paths)
    owner = "operator:native-receipt-finalize-" + uuid.uuid4().hex
    snapshots = None
    valid = False

    def verify_leases() -> None:
        live = resources.inspect_resources(keys)
        if live != {item["resource_key"]: item for item in snapshots}:
            raise RuntimeError("native finalization resource ownership changed")

    def cleanup() -> None:
        # A unique, server-generated owner permits exact readback after an
        # uncertain acquisition. Never release a foreign or changed snapshot.
        live = resources.inspect_resources(keys)
        expected = ({item["resource_key"]: item for item in snapshots}
                    if valid else live)
        owned = {key: item for key, item in live.items()
                 if key in keys and item.get("owner_id") == owner
                 and item == expected.get(key)}
        if owned:
            release_keys = sorted(owned)
            released = resources.release_resources(
                owner, release_keys, expected_leases=[owned[key] for key in release_keys])
            if (released.get("snapshot_guarded") is not True
                    or {item["resource_key"] for item in released.get("released", [])} != set(release_keys)):
                raise RuntimeError("native finalization lease release was not verified")
        if valid and set(owned) != set(keys):
            raise RuntimeError("native finalization lease ownership changed before cleanup")

    try:
        acquisition = resources.acquire_resources(
            owner, keys, purpose="native Day2 receipt compilation and publication",
            ttl_seconds=600,
        )
        snapshots = acquisition.get("leases")
        valid = (isinstance(snapshots, list) and len(snapshots) == len(keys)
                 and all(isinstance(item, dict) and item.get("owner_id") == owner
                         and isinstance(item.get("resource_key"), str) for item in snapshots)
                 and {item.get("resource_key") for item in snapshots} == set(keys))
        if not valid:
            raise RuntimeError("native finalization lease acquisition was not verified")
        verify_leases()
        _assert_source(operator, repo, revision)
        existing = _existing(repo, receipts, revision)
        if existing is not None:
            verify_leases()
            result = (*existing, True)
        else:
            result = (*_finalize_owned(operator, repo, receipts, revision, task, verify_leases), False)
    except Exception as original:
        # A conflict during atomic acquisition has no effect; a later conflict
        # must still clean up any acquired leases.
        if isinstance(original, resources.ResourceConflict) and snapshots is None:
            raise
        try:
            cleanup()
        except Exception as release_error:
            raise original from release_error
        raise
    cleanup()
    return result


def _finalize_owned(operator: Any, repo: Path, receipts: Path, revision: str,
                    task: dict[str, Any], verify_leases: Callable[[], None]) -> tuple[Path, dict[str, Any], str]:
    lifecycle = _lifecycle_bytes(task)
    output = tasks.grabowski_task_logs(task["task_id"], max_lines=2000)
    if output.get("output_source") != "private-task-files-v1":
        raise RuntimeError("native build requires the complete private task output")
    raw = _command_output(output["result"]).encode("utf-8")
    managed = _json_bytes(raw)
    identity = managed.get("identity_sha256")
    if not isinstance(identity, str) or not _SHA.fullmatch(identity):
        raise ValueError("native producer output has no valid identity")
    native = receipts / (identity + ".json")
    native_raw = _read(native)
    if _json_bytes(native_raw) != managed:
        raise ValueError("native producer receipt differs from actual task output")
    operator._require_operator_mutation(
        "terminal_execute", path=str(receipts), repo=str(repo), host="heim-pc")
    _assert_source(operator, repo, revision)
    if receipts.is_symlink() or not receipts.is_dir():
        raise ValueError("native receipts directory is not canonical")
    verify_leases()
    with tempfile.TemporaryDirectory(prefix=".day2-input-", dir=receipts) as scratch:
        observed = Path(scratch) / "output.json"
        observed.write_bytes(raw)
        native_snapshot = Path(scratch) / "native.json"
        native_snapshot.write_bytes(native_raw)
        lifecycle_snapshot = Path(scratch) / "lifecycle.json"
        lifecycle_snapshot.write_bytes(lifecycle)
        compiled = _compiler(repo, "compile-native-build-receipt", str(native_snapshot),
                             str(lifecycle_snapshot), str(observed))
        value = _json_bytes(compiled)
        if (value.get("source_revision") != revision
                or value.get("activation_authorized") is not False
                or not _root_matches(value)):
            raise ValueError("compiled native receipt is not current non-authorizing evidence")
        compiled_path = Path(scratch) / "compiled.json"
        compiled_path.write_bytes(compiled)
        if _json_bytes(_compiler(repo, "validate-build-receipt", str(compiled_path))) != value:
            raise ValueError("compiled receipt validation did not reproduce evidence")
        _assert_source(operator, repo, revision)
        verify_leases()
        operator._require_operator_mutation(
            "terminal_execute", path=str(receipts), repo=str(repo), host="heim-pc")
        target = _publish(receipts, compiled)
    value, digest = _validated(repo, target, revision)
    _assert_source(operator, repo, revision)
    verify_leases()
    return target, value, digest


def run(operator: Any, parameters: dict[str, str] | None) -> dict[str, Any]:
    plan(parameters)
    home = operator.HOME
    repo = home / "repos/heim-pc"
    receipts = home / ".local/state/heim-pc/managed-builds/native-nix/receipts"
    operator._require_operator_mutation(
        "terminal_execute", path=str(repo), repo=str(repo), host="heim-pc")
    revision = _protected_revision(operator)
    if not _checkout_matches(operator, repo, revision):
        sync = _sync_checkout(repo, revision)
        if sync.get("status") != "passed":
            return _result("checkout_sync_required", revision, sync=sync)
        _assert_source(operator, repo, revision)
    try:
        existing = _existing(repo, receipts, revision)
    except ReceiptInventoryError as exc:
        return _result("receipt_inventory_reconciliation_required", revision, reason=str(exc))
    if existing is not None:
        path, receipt, digest = existing
        _assert_source(operator, repo, revision)
        return _result("receipt_ready", revision, reused=True, receipt_path=str(path),
                       receipt_sha256=digest, system_closure=receipt["system_closure"])
    argv, keys = _task_command(home, revision)
    task = _matching_task(argv, keys)
    if task is None:
        _assert_source(operator, repo, revision)
        if not _producer_matches(home, repo):
            # The mutating operation admits this fixed projection explicitly;
            # the existing grip additionally gates every exact installer target.
            operator._require_operator_mutation(
                "terminal_execute", path=str(home / ".local/lib/heim-pc/managed-build"),
                repo=str(repo), host="heim-pc")
            sync = _sync_checkout(repo, revision, project_producer=True)
            if sync.get("status") != "passed":
                return _result("producer_sync_required", revision, sync=sync)
            _assert_source(operator, repo, revision)
            if not _producer_matches(home, repo):
                raise RuntimeError("installed native producer remains inconsistent after projection")
        producer_plan = _producer_plan(repo, receipts, argv, revision)
        # Re-read owner state after planning; another regular start may now exist.
        task = _matching_task(argv, keys)
        if task is None:
            prior = Path(producer_plan["receipt"])
            fence = Path(producer_plan["active_fence"])
            if prior.exists() or prior.is_symlink() or fence.exists() or fence.is_symlink():
                return _result("origin_evidence_reconciliation_required", revision,
                               native_identity=producer_plan["identity_sha256"])
            if producer_plan["blocked"]:
                return _result("build_budget_blocked", revision)
            _assert_source(operator, repo, revision)
            if not _producer_matches(home, repo):
                raise RuntimeError("installed native producer changed before build admission")
            # The generic task gate scopes the working directory. Explicitly
            # admit this known producer's state writes and all three leases.
            operator._require_operator_mutation(
                "terminal_execute", path=str(receipts.parent), repo=str(repo), host="heim-pc")
            for key in keys:
                operator._require_operator_mutation(
                    "resource_lease", path=key.removeprefix("path:"), repo=str(repo), host="heim-pc")
            try:
                launch = tasks.grabowski_task_start(
                    host="heim-pc", argv=argv, cwd=str(repo), runtime_seconds=5700,
                    resource_keys=keys, resume_policy="never",
                )
                task = launch["task"]
            except resources.ResourceConflict:
                # The task owner serializes starts and deduplicates exact identities.
                # A conflicting start is observed, never relaunched blindly.
                task = _matching_task(argv, keys)
                if task is None:
                    return _result("build_resources_busy", revision)
    if task["state"] in _ACTIVE:
        task = tasks.grabowski_task_status(task["task_id"])
    if task["state"] in _ACTIVE:
        return _result("pending", revision, task_id=task["task_id"])
    if task["state"] != "completed":
        return _result("task_requires_reconciliation", revision, task_id=task["task_id"],
                       task_state=task["state"])
    try:
        target, receipt, digest, reused = _finalize(operator, repo, receipts, revision, task)
    except resources.ResourceConflict:
        return _result("finalization_busy", revision)
    except ReceiptInventoryError as exc:
        return _result("receipt_inventory_reconciliation_required", revision, reason=str(exc))
    return _result("receipt_ready", revision, reused=reused, receipt_path=str(target),
                   receipt_sha256=digest, system_closure=receipt["system_closure"])


def preflight_plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    """Describe the observation-only prerequisite; never authorize activation."""
    if parameters not in (None, {}):
        raise ValueError("native Day2 preflight takes no parameters")
    return {
        "name": PREFLIGHT_OPERATION,
        "description": "Verify existing protected-main Day2 build evidence without activation.",
        "parameter_names": [],
        "effect": "read_only",
        "activation_authorized": False,
        "steps": ["observe exact protected-main checkout",
                  "reuse existing canonical build receipt",
                  "verify independent hosted build provenance",
                  "recheck source and receipt; report missing activation authority"],
    }


def _verify_preflight_provenance(repo: Path, path: Path) -> dict[str, Any]:
    # Reuse the canonical verifier. This is ordinary-user observation of
    # evidence, not authentication of a same-UID producer or an authority grant.
    outcome = subprocess.run(
        [sys.executable, "-I", "-B", str(repo / "scripts/nixos_day2_provenance.py"), str(path)],
        cwd=repo, env=_subprocess_environment(repo), capture_output=True,
        timeout=300, check=False,
    )
    if outcome.returncode != 0:
        raise RuntimeError("independent Day2 provenance verification failed")
    return _json_bytes(outcome.stdout)


def preflight(operator: Any, parameters: dict[str, str] | None) -> dict[str, Any]:
    preflight_plan(parameters)
    operator._require_operator_capability("terminal_execute")
    home = operator.HOME
    repo = home / "repos/heim-pc"
    receipts = home / ".local/state/heim-pc/managed-builds/native-nix/receipts"
    revision = _protected_revision(operator)

    def result(status: str, **fields: Any) -> dict[str, Any]:
        return {
            "operation": PREFLIGHT_OPERATION, "status": status,
            "source_revision": revision, "success": False,
            "activation_authorized": False, "effect_started": False,
            "does_not_establish": ["local_same_uid_lifecycle_authenticity",
                                   "activation_authority", "production_rollout"],
            **fields,
        }

    if not _checkout_matches(operator, repo, revision):
        return result("checkout_sync_required")
    try:
        existing = _existing(repo, receipts, revision)
    except ReceiptInventoryError:
        return result("receipt_inventory_reconciliation_required")
    if existing is None:
        return result("build_receipt_required")
    path, receipt, digest = existing
    _assert_source(operator, repo, revision)
    try:
        proof = _verify_preflight_provenance(repo, path)
        evidence = receipt["native_evidence"]
        native = evidence["native_receipt"]
        expected = {
            "schema_version": 1,
            "kind": "heim_pc.day2_verified_build_provenance",
            "source_revision": revision,
            "system_closure": receipt["system_closure"],
            "build_receipt_sha256": digest,
            "native_build_identity_sha256": native["identity_sha256"],
            "native_build_incarnation_id": native["incarnation_id"],
            "task_lifecycle_receipt_sha256": evidence["task_lifecycle"]["receipt_sha256"],
            "nar_hash": native["closure"]["nar_hash"],
            "activation_authorized": False,
        }
        if (type(proof.get("schema_version")) is not int
                or proof.get("activation_authorized") is not False
                or any(proof.get(key) != value for key, value in expected.items())
                or any(not isinstance(proof.get(key), str) or not _SHA.fullmatch(proof[key])
                       for key in ("closure_manifest_sha256", "observation_sha256",
                                   "verified_predicate_sha256"))
                or any(type(proof.get(key)) is not int or proof[key] < 1
                       for key in ("closure_path_count", "run_id", "run_attempt",
                                   "build_job_id", "attestation_job_id"))):
            return result("provenance_binding_mismatch")
        if hashlib.sha256(_read(path)).hexdigest() != digest or not _root_matches(receipt):
            return result("receipt_drift")
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        return result("provenance_not_verified")
    _assert_source(operator, repo, revision)
    # A successful proof is still not authority. There is deliberately no
    # authority issuer, dispatch, lease acquisition or mutation in this path.
    return result("activation_blocked", preflight_complete=True,
                  provenance_verified=True, receipt_path=str(path),
                  receipt_sha256=digest, system_closure=receipt["system_closure"],
                  provenance=proof, blocker="supported_activation_authority_required")


def stage_plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    """Stage only the independently verified protected-main next boot."""
    if parameters not in (None, {}):
        raise ValueError("native Day2 staging takes no parameters")
    return {
        "name": STAGE_OPERATION,
        "description": "Stage verified protected main for OneShot boot; retain Approved and Recovery.",
        "parameter_names": [],
        "effect": "boot_critical",
        "steps": ["authorize existing power and resource capabilities",
                  "reserve host and canonical build evidence",
                  "compile independently verified next-boot request",
                  "dispatch exact native executor and validate staging receipt",
                  "on response loss observe manager before exact receipt readback",
                  "persist the validated staging receipt in the existing receipt directory"],
        "reboot": False,
        "promotion": False,
    }


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def _canonical_digest(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _prepare_stage(repo: Path, prior: str, receipt_raw: bytes,
                   authority: dict[str, Any]) -> dict[str, Any]:
    # The current immutable system owns the preparation executable. Never run
    # a caller-selected program or elevate a mutable repository script.
    prepare = Path(prior) / "sw/bin/heim-pc-nixos-day2-prepare"
    request = {
        "receipt_text": receipt_raw.decode("utf-8"),
        "authority_text": json.dumps(authority, sort_keys=True),
        "expected_authority_sha256": _canonical_digest(authority),
        "reserved_target": "host:heim-pc",
    }
    outcome = subprocess.run(
        [str(prepare)], input=json.dumps(request).encode(), cwd=repo,
        env=_subprocess_environment(repo), capture_output=True, timeout=300, check=False,
    )
    if outcome.returncode != 0:
        raise RuntimeError("immutable Day2 preparation failed")
    return _json_bytes(outcome.stdout)


def _stage_argv(prepared: dict[str, Any], authority: dict[str, Any],
                receipt: dict[str, Any], receipt_raw: bytes) -> list[str]:
    """Accept only the existing compiler's exact manager/executor protocol."""
    proof = prepared.get("provenance")
    if not isinstance(proof, dict) or any(
        proof.get(key) != value for key, value in {
            "kind": "heim_pc.day2_verified_build_provenance",
            "source_revision": authority["source_revision"],
            "system_closure": authority["system_closure"],
            "build_receipt_sha256": hashlib.sha256(receipt_raw).hexdigest(),
            "activation_authorized": False,
        }.items()
    ):
        raise RuntimeError("Day2 preparation provenance binding mismatch")
    argv = prepared.get("argv")
    request_id = prepared.get("request_id")
    if (not isinstance(request_id, str)
            or not re.fullmatch(r"activate-[0-9a-f]{48}", request_id)
            or not isinstance(argv, list) or not all(isinstance(x, str) for x in argv)):
        raise RuntimeError("Day2 preparation manager request invalid")
    unit = "heim-pc-nixos-day2-" + request_id + ".service"
    prefix = [
        str((Path(authority["prior_closure"]) / "sw/bin/systemd-run").resolve(strict=True)),
        "--system", "--wait", "--collect", "--pipe", "--unit=" + unit,
        "--property=Type=exec", "--property=Slice=system.slice",
        "--property=Restart=no", "--property=KillMode=mixed",
        "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity", "--",
        str((Path(authority["system_closure"]) / "sw/bin/heim-pc-nixos-activation-executor").resolve(strict=True)),
    ]
    if (prepared.get("unit") != unit or prepared.get("cwd") != "/"
            or prepared.get("timeout_seconds") != 3600
            or prepared.get("activation_authorized") is not False
            or prepared.get("effect_started") is not False
            or argv[:len(prefix)] != prefix or len(argv) != len(prefix) + 13):
        raise RuntimeError("Day2 manager command is outside the fixed protocol")
    bundle = _json_bytes(argv[-1].encode())
    plan = bundle.get("plan.json")
    if (set(bundle) != {"plan.json", "build-receipt.json", "authority.json"}
            or not isinstance(plan, dict)
            or bundle.get("build-receipt.json") != receipt
            or bundle.get("authority.json") != authority
            or any(plan.get(key) != value for key, value in {
                "mode": "next-boot", "target": "host:heim-pc",
                "system_closure": authority["system_closure"],
                "prior_closure": authority["prior_closure"],
                "source_revision": authority["source_revision"],
            }.items())):
        raise RuntimeError("Day2 request bundle binding mismatch")
    plan_digest = _canonical_digest(plan)
    binding = [
        "--request-id", request_id,
        "--expected-build-receipt-sha256", _canonical_digest(receipt),
        "--expected-authority-sha256", _canonical_digest(authority),
        "--expected-plan-sha256", plan_digest, "--expected-target", "host:heim-pc",
    ]
    if (request_id != "activate-" + plan_digest[:48]
            or argv[len(prefix):-1] != ["execute-activation", *binding, "--request-bundle-json"]
            or prepared.get("readback_argv") != [*prefix, "read-staging-receipt", *binding]):
        raise RuntimeError("Day2 exact dispatch binding mismatch")
    return argv


def _stage_result(response: dict[str, Any], authority: dict[str, Any],
                  prepared: dict[str, Any]) -> dict[str, Any]:
    result = {"operation": STAGE_OPERATION, "status": "staging_unconfirmed",
              "success": False, "effect_started": None, "effect_attempted": True,
              "activation_authorized": True,
              "request_id": prepared["request_id"], "broker_request_id": response.get("request_id"),
              "boot_proven": False, "promotion_complete": False}
    # A lost response is not a reason to issue another mutation. Root-owned
    # executor receipts and existing boot state remain the reconciliation source.
    broker = response.get("broker_response")
    if response.get("success") is not True or not isinstance(broker, dict):
        return result
    try:
        staging = _json_bytes(broker["stdout"].encode())
        digest = staging["receipt_sha256"]
        body = {key: value for key, value in staging.items() if key != "receipt_sha256"}
        plan = _json_bytes(prepared["argv"][-1].encode())["plan.json"]
        expected = {
            "schema_version": 1, "kind": "heim_pc.nixos_activation_runtime_execution_v1",
            "result": "executed", "operation": "activation", "mode": "next-boot",
            "request_id": prepared["request_id"], "target": "host:heim-pc",
            "system_closure": authority["system_closure"], "prior_closure": authority["prior_closure"],
            "source_revision": authority["source_revision"],
            "build_receipt_sha256": authority["build_receipt_sha256"],
            "authority_sha256": _canonical_digest(authority),
            "plan_sha256": _canonical_digest(plan),
            "next_boot_staged": True, "boot_proven": False,
            "transaction_gc_roots_released": True,
            "final_activation_receipt_established": False,
        }
        if digest != _canonical_digest(body) or any(
            staging.get(key) != value for key, value in expected.items()
        ):
            return result
    except (KeyError, TypeError, ValueError, AttributeError):
        return result
    return {**result, "status": "next_boot_staged", "success": True,
            "effect_started": True, "staging_receipt": staging}


def _observe_stage_manager(prepared: dict[str, Any], authority: dict[str, Any]) -> dict[str, Any]:
    """The native manager owns unit lifetime; absence permits readback, not a retry."""
    unit = prepared["unit"]
    properties = ("LoadState", "ActiveState", "SubState", "MainPID", "ControlGroup", "Job")
    try:
        systemctl = (Path(authority["prior_closure"]) / "sw/bin/systemctl").resolve(strict=True)
        completed = subprocess.run(
            [str(systemctl), "--system", "show", unit, "--no-pager",
             "--property=" + ",".join(properties)],
            cwd="/", env={"PATH": "/run/current-system/sw/bin", "LANG": "C", "LC_ALL": "C"},
            capture_output=True, timeout=10, check=False,
        )
        if completed.returncode != 0 or len(completed.stdout) > 4096 or completed.stderr:
            raise ValueError("manager status unavailable")
        observed = {}
        for line in completed.stdout.decode("utf-8", "strict").splitlines():
            key, sep, value = line.partition("=")
            if not sep or key not in properties or key in observed:
                raise ValueError("manager status malformed")
            observed[key] = value
        if set(observed) != set(properties):
            raise ValueError("manager status incomplete")
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        return {"unit": unit, "state": "unknown"}
    collected = observed == {
        "LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead",
        "MainPID": "0", "ControlGroup": "", "Job": "",
    }
    # Even absent is not proof of no effect: the broker may still launch, or
    # a previous effect may have completed. Only the exact root receipt proves it.
    return {"unit": unit, "state": "collected" if collected else "present",
            "properties": observed}


def _broker_failure_diagnostic(response: dict[str, Any]) -> dict[str, Any]:
    """Retain bounded, already redacted client diagnostics, never the request or stdout.

    These are explanatory observations only, not a pre-effect refusal proof.
    The canonical power client has already redacted its broker response and stderr.
    """
    diagnostic: dict[str, Any] = {}
    broker = response.get("broker_response")
    if isinstance(broker, dict):
        if type(broker.get("returncode")) is int:
            diagnostic["returncode"] = broker["returncode"]
        for key in ("error", "stderr"):
            value = broker.get(key)
            if isinstance(value, str) and value.strip():
                diagnostic[key] = value[-1024:]
                if len(value) > 1024:
                    diagnostic[key + "_truncated"] = True
    if type(response.get("broker_client_timed_out")) is bool:
        diagnostic["client_timed_out"] = response["broker_client_timed_out"]
    transport = response.get("stderr")
    if isinstance(transport, str) and transport.strip():
        diagnostic["client_stderr"] = transport[-1024:]
        if len(transport) > 1024:
            diagnostic["client_stderr_truncated"] = True
    return diagnostic


def _dispatch_stage(operator: Any, privileged: Any, prepared: dict[str, Any],
                    authority: dict[str, Any]) -> dict[str, Any]:
    """One activation attempt; reconcile an uncertain result using the existing executor."""
    def invoke(argv: list[str], timeout: int, justification: str,
               dispatch_state: Any = None) -> dict[str, Any]:
        try:
            result = privileged._run_power_command(
                argv=argv, cwd="/", timeout_seconds=timeout, justification=justification,
                dispatch_state=dispatch_state,
            )
            if isinstance(result, dict):
                return result
            return {"success": False, "error_type": "InvalidBrokerResponse"}
        except Exception as exc:
            # Transport failure is not proof of no effect. Never retry activation.
            return {"success": False, "error_type": type(exc).__name__}

    # Only the actual client observes whether its socket send was attempted.
    # No exception class or negative broker response alone proves no effect.
    dispatch = privileged._PowerDispatchState()
    response = invoke(prepared["argv"], 3600,
                      "Stage independently verified protected-main Heim-PC OneShot boot; retain Approved and Recovery.",
                      dispatch)
    if dispatch.attempted is False:
        return {"operation": STAGE_OPERATION, "status": "staging_not_started",
                "success": False, "effect_started": False, "effect_attempted": False,
                "activation_authorized": True, "request_id": prepared["request_id"],
                "broker_request_id": response.get("request_id"),
                "broker_error_type": response.get("error_type"),
                "broker_diagnostic": _broker_failure_diagnostic(response),
                "boot_proven": False, "promotion_complete": False,
                "reconciliation_required": False}
    result = _stage_result(response, authority, prepared)
    if result["success"]:
        return result

    # The executor intentionally owns the native flock until real quiescence.
    # A same-name readback cannot run until PID 1 has collected the first unit.
    # Do not impose a deadline on the boot-critical transaction or infer that
    # a timeout/expired scheduling lease means the effect has ended.
    manager = _observe_stage_manager(prepared, authority)
    readback_attempted = False
    observed: dict[str, Any] = {}
    if manager["state"] == "collected":
        try:
            operator._require_operator_mutation("power_execute", host="heim-pc")
            readback_attempted = True
            observed = invoke(prepared["readback_argv"], 60,
                              "Read existing exact Heim-PC Day2 OneShot staging receipt; no activation retry.")
            reconciled = _stage_result(observed, authority, prepared)
        except Exception as exc:
            observed = {"success": False, "error_type": type(exc).__name__}
            reconciled = result
        if reconciled["success"]:
            return {**reconciled, "recovered_staging_readback": True,
                    "initial_broker_request_id": response.get("request_id"),
                    "initial_broker_diagnostic": _broker_failure_diagnostic(response)}
    return {**result, "manager_observation": manager,
            "readback_attempted": readback_attempted,
            "broker_error_type": response.get("error_type"),
            "broker_diagnostic": _broker_failure_diagnostic(response),
            "readback_error_type": observed.get("error_type"),
            "readback_broker_diagnostic": _broker_failure_diagnostic(observed),
            "readback_broker_request_id": observed.get("request_id"),
            "reconciliation_required": True,
            "recovery_binding": {
                "request_id": prepared["request_id"],
                "target": "host:heim-pc",
                "system_closure": authority["system_closure"],
                "build_receipt_sha256": authority["build_receipt_sha256"],
                "authority_sha256": _canonical_digest(authority),
                "plan_sha256": _canonical_digest(_json_bytes(prepared["argv"][-1].encode())["plan.json"]),
            }}


def _release_stage_leases(owner: str, snapshots: list[dict[str, Any]]) -> None:
    if not snapshots:
        return
    keys = [item["resource_key"] for item in snapshots]
    released = resources.release_resources(owner, keys, expected_leases=snapshots)
    if (released.get("snapshot_guarded") is not True
            or {item["resource_key"] for item in released.get("released", [])} != set(keys)):
        raise RuntimeError("Day2 lease release was not verified")


def stage(operator: Any, privileged: Any, parameters: dict[str, str] | None) -> dict[str, Any]:
    stage_plan(parameters)
    # Authorization comes from the authenticated mutation call and existing
    # power policy, never from the build attestation or preparer output.
    operator._require_operator_mutation("power_execute", host="heim-pc")
    home = operator.HOME
    repo = home / "repos/heim-pc"
    receipts = home / ".local/state/heim-pc/managed-builds/native-nix/receipts"
    keys = ["host:heim-pc", "path:" + str(repo), "path:" + str(receipts.parent)]
    for key in keys:
        operator._require_operator_mutation("resource_lease", host="heim-pc",
                                           path=key[5:] if key.startswith("path:") else None)
    owner = "operator:native-day2-stage-" + uuid.uuid4().hex
    try:
        lease = resources.acquire_resources(owner, keys, purpose="native Day2 next-boot staging",
                                             ttl_seconds=4200)
    except resources.ResourceConflict:
        return {"operation": STAGE_OPERATION, "status": "resources_busy", "success": False,
                "effect_started": False}
    snapshots = lease.get("leases") if isinstance(lease, dict) else None
    if (not isinstance(snapshots, list) or len(snapshots) != len(keys)
            or any(not isinstance(item, dict) or item.get("owner_id") != owner
                   or not isinstance(item.get("resource_key"), str)
                   or type(item.get("expires_at_unix")) is not int for item in snapshots)
            or {item["resource_key"] for item in snapshots} != set(keys)):
        # No privileged dispatch is possible yet. Recover the exact live
        # snapshots of this unique owner only; never release another owner
        # or use an unguarded/forced cleanup.
        try:
            observed = resources.inspect_resources(keys)
            _release_stage_leases(owner, [item for key, item in observed.items()
                                         if key in keys and item.get("owner_id") == owner])
        except Exception as exc:
            raise RuntimeError(f"Day2 lease acquisition unconfirmed; cleanup pending for {owner}") from exc
        raise RuntimeError("Day2 lease acquisition is unconfirmed")
    lease_expires = min(item["expires_at_unix"] for item in snapshots)
    effect_unconfirmed = False
    result: dict[str, Any] | None = None

    def verify_lease() -> None:
        if resources.inspect_resources(keys) != {item["resource_key"]: item for item in snapshots}:
            raise RuntimeError("Day2 resource ownership changed")
    try:
        verify_lease()
        revision = _protected_revision(operator)
        if not _checkout_matches(operator, repo, revision):
            return {"operation": STAGE_OPERATION, "status": "checkout_sync_required",
                    "success": False, "effect_started": False}
        existing = _existing(repo, receipts, revision)
        if existing is None:
            return {"operation": STAGE_OPERATION, "status": "build_receipt_required",
                    "success": False, "effect_started": False}
        path, receipt, digest = existing
        receipt_raw = _read(path)
        if hashlib.sha256(receipt_raw).hexdigest() != digest:
            raise RuntimeError("Day2 receipt drift")
        prior = str(Path("/run/current-system").resolve(strict=True))
        target = receipt["system_closure"]
        if prior == target:
            return {"operation": STAGE_OPERATION, "status": "already_current",
                    "success": False, "effect_started": False}
        for closure in (prior, target):
            if not re.fullmatch(r"/nix/store/[0-9a-z]{32}-nixos-system-heim-pc-[^/]+", closure):
                raise RuntimeError("Day2 closure is outside the Heim-PC system contract")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        authority = {
            "schema_version": 1, "kind": "heim_pc.nixos_activation_authority",
            "effect_class": "activation", "mode": "next-boot", "target": "host:heim-pc",
            "source_revision": revision, "system_closure": target, "prior_closure": prior,
            "build_receipt_sha256": _canonical_digest(receipt),
            "recovery_path": "retain-approved-and-recovery",
            "issued_at": now.isoformat().replace("+00:00", "Z"),
            "expires_at": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        }
        prepared = _prepare_stage(repo, prior, receipt_raw, authority)
        _stage_argv(prepared, authority, receipt, receipt_raw)
        _assert_source(operator, repo, revision)
        if (_read(path) != receipt_raw or not _root_matches(receipt)
                or str(Path("/run/current-system").resolve(strict=True)) != prior):
            raise RuntimeError("Day2 evidence changed before dispatch")
        verify_lease()
        operator._require_operator_mutation("power_execute", host="heim-pc")
        effect_unconfirmed = True
        result = _dispatch_stage(operator, privileged, prepared, authority)
        effect_unconfirmed = not result["success"] and result.get("effect_started") is not False
        if result["success"]:
            # The broker result has already been checked against the exact
            # build, authority and plan by _stage_result (including readback).
            # Persist that same evidence before returning it or releasing the
            # reservation. No new authority and no second activation request.
            try:
                staging = result["staging_receipt"]
                staging_raw = json.dumps(staging, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=False, allow_nan=False).encode()
                staging_path = _publish(receipts, staging_raw,
                                        staging_sha256=staging["receipt_sha256"])
            except Exception as exc:
                # A known successful boot effect stays known even if the
                # operator-side durable copy fails. Keep the original result
                # available for reconciliation, never repeat activation.
                result.update(staging_receipt_persisted=False,
                              staging_receipt_persistence_error_type=type(exc).__name__)
            else:
                result.update(staging_receipt_persisted=True,
                              staging_receipt_path=str(staging_path),
                              staging_receipt_sha256=hashlib.sha256(staging_raw).hexdigest())
        if effect_unconfirmed:
            result["lease_owner_id"] = owner
            result["lease_expires_at_unix"] = lease_expires
            result["lease_scope"] = "bounded_launch_coordination_not_effect_lifetime"
        return result
    finally:
        # The finite lease coordinates preparation/dispatch and uncertain launch.
        # It is NOT the effect-lifetime mutex. The native root executor's flock,
        # transaction GC roots and systemd's ordered shutdown/controlled stop
        # protect boot effects even if this caller disappears. No model-owned
        # renewal loop or forced executor timeout is required.
        if not effect_unconfirmed:
            try:
                _release_stage_leases(owner, snapshots)
            except Exception as exc:
                if result is None:
                    # No dispatch result exists; there is no completed effect
                    # whose evidence can be accidentally hidden by cleanup.
                    raise
                # Preserve the returned staging receipt, even when cleanup
                # failed. A known effect must never become an ambiguous failure.
                result.update(lease_release_verified=False, lease_owner_id=owner,
                              lease_release_error_type=type(exc).__name__)
            else:
                if result is not None:
                    result["lease_release_verified"] = True


OBSERVE_OPERATION = "native-nix-day2-observe"
_BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_HEIM_CLOSURE = re.compile(r"/nix/store/[0-9a-z]{32}-nixos-system-heim-pc-[^/]+\Z")
_PERSISTENT_STATE_KIND = "heim_pc.nixos_persistent_runtime_state_v2"


def observe_plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    """Observe the actual staged boot, without granting promotion authority."""
    if parameters not in (None, {}, {"promotion_evidence": "verify"}):
        raise ValueError("native Day2 observation accepts only optional promotion_evidence=verify")
    return {
        "name": OBSERVE_OPERATION,
        "description": "Observe the exact staged Heim-PC boot and retained fallback through the native root executor.",
        "parameter_names": ["promotion_evidence (optional: verify)"],
        "effect": "read_only",
        "steps": ["authorize existing power policy and reserve host and receipts",
                  "resolve booted closure and its unique retained staging receipt",
                  "prepare and verify exact immutable observation command",
                  "observe native boot state and validate the bound result",
                  "optionally verify the staged build provenance and exact source archive"],
        "promotion": False, "reboot": False,
    }


def _live_boot_identity() -> dict[str, str]:
    paths = {
        "current": "/run/current-system", "booted": "/run/booted-system",
        "profile": "/nix/var/nix/profiles/system",
        "approved": "/nix/var/nix/profiles/system-profiles/heim-pc-approved",
        "recovery": "/nix/var/nix/profiles/system-profiles/heim-pc-recovery",
    }
    value = {key: str(Path(path).resolve(strict=True)) for key, path in paths.items()}
    value["boot_id"] = Path("/proc/sys/kernel/random/boot_id").read_text(
        encoding="ascii").strip()
    if (not _BOOT_ID.fullmatch(value["boot_id"])
            or any(not _HEIM_CLOSURE.fullmatch(value[key]) for key in paths)):
        raise RuntimeError("native post-boot identity is invalid")
    return value


def _staged_boot_receipt(receipts: Path, live: dict[str, str]) -> tuple[Path, bytes, dict[str, Any]] | None:
    if receipts.is_symlink() or not receipts.is_dir():
        raise ReceiptInventoryError("native staging receipt directory is unavailable")
    matching = []
    for path in sorted(receipts.glob("staging-*.json")):
        raw = _read(path)
        receipt = _json_bytes(raw)
        if receipt.get("system_closure") != live["booted"]:
            continue
        self_digest = receipt.get("receipt_sha256")
        plan = receipt.get("plan_sha256")
        stage_id = receipt.get("staging_boot_id")
        state = receipt.get("boot_state_after")
        if (not isinstance(self_digest, str) or not _SHA.fullmatch(self_digest)
                or path.name != "staging-" + self_digest + ".json"
                or _canonical_digest({k: v for k, v in receipt.items()
                                      if k != "receipt_sha256"}) != self_digest
                or type(receipt.get("schema_version")) is not int
                or receipt["schema_version"] != 1
                or receipt.get("kind") != "heim_pc.nixos_activation_runtime_execution_v1"
                or receipt.get("result") != "executed"
                or receipt.get("operation") != "activation"
                or receipt.get("mode") != "next-boot"
                or receipt.get("target") != "host:heim-pc"
                or receipt.get("next_boot_staged") is not True
                or receipt.get("boot_proven") is not False
                or not isinstance(receipt.get("source_revision"), str)
                or not _REV.fullmatch(receipt["source_revision"])
                or not isinstance(plan, str) or not _SHA.fullmatch(plan)
                or receipt.get("request_id") != "activate-" + plan[:48]
                or not isinstance(stage_id, str) or not _BOOT_ID.fullmatch(stage_id)
                or not isinstance(state, dict)):
            raise ReceiptInventoryError("invalid staging receipt for running closure")
        if (stage_id != live["boot_id"]
                and state.get("approved") == live["approved"]
                and state.get("recovery") == live["recovery"]
                and state.get("profile") == live["profile"]):
            matching.append((path, raw, receipt))
    if len(matching) > 1:
        raise ReceiptInventoryError("ambiguous staging receipts for running closure")
    return matching[0] if matching else None


def _staged_build_receipt(receipts: Path, staging: dict[str, Any]) -> tuple[Path, bytes, dict[str, Any]] | None:
    """Resolve the exact build bound by the staged effect, never today's main.

    This is identity selection, not independent provenance or promotion
    authority. The native promotion compiler must still verify its inputs.
    """
    digest = staging.get("build_receipt_sha256")
    if not isinstance(digest, str) or not _SHA.fullmatch(digest):
        raise ReceiptInventoryError("staging receipt lacks its exact build binding")
    if receipts.is_symlink() or not receipts.is_dir():
        raise ReceiptInventoryError("native build receipt directory is unavailable")
    matching = []
    for path in sorted(receipts.glob("day2-*.json")):
        raw = _read(path)
        build = _json_bytes(raw)
        if _canonical_digest(build) != digest:
            continue
        if (path.name != "day2-" + hashlib.sha256(raw).hexdigest() + ".json"
                or type(build.get("schema_version")) is not int
                or build["schema_version"] != 2
                or build.get("kind") != "heim_pc.nixos_build_receipt"
                or build.get("result") != "succeeded"
                or build.get("profile") != "native-nix"
                or build.get("effect_class") != "build"
                or build.get("effect_scope") != "boot-critical"
                or build.get("activation_authorized") is not False
                or build.get("source_revision") != staging["source_revision"]
                or build.get("system_closure") != staging["system_closure"]):
            raise ReceiptInventoryError("staged build receipt identity is inconsistent")
        matching.append((path, raw, build))
    if len(matching) > 1:
        raise ReceiptInventoryError("ambiguous exact staged build receipt bytes")
    return matching[0] if matching else None


def _promotion_build_projection(path: Path, raw: bytes, build: dict[str, Any]) -> dict[str, Any]:
    if _read(path) != raw:
        raise ReceiptInventoryError("staged build receipt changed during selection")
    return {
        "status": "bound", "receipt_path": str(path),
        "receipt_file_sha256": hashlib.sha256(raw).hexdigest(),
        "receipt_sha256": _canonical_digest(build),
        "source_revision": build["source_revision"],
        "system_closure": build["system_closure"],
        "provenance_verified": False, "promotion_authorized": False,
    }


def _promotion_build_binding(receipts: Path, staging: dict[str, Any]) -> dict[str, Any]:
    """Expose the server-resolved input without claiming a new proof or effect."""
    try:
        selected = _staged_build_receipt(receipts, staging)
        if selected is None:
            return {"status": "build_receipt_required"}
        return _promotion_build_projection(*selected)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
        # Keep a valid boot observation even when its separate build evidence
        # needs reconciliation. Never silently substitute another revision.
        return {"status": "receipt_inventory_reconciliation_required",
                "error_type": type(exc).__name__}


def _verify_booted_promotion_provenance(repo: Path, live: dict[str, str],
                                        path: Path, raw: bytes,
                                        build: dict[str, Any]) -> dict[str, Any]:
    """Reuse the booted system's immutable verifier for the exact staged build."""
    package = (Path(live["booted"]) / "sw/bin/heim-pc-nixos-day2-prepare").resolve(strict=True).parent.parent
    if not re.fullmatch(r"/nix/store/[0-9a-z]{32}-heim-pc-nixos-day2-preparation", str(package)):
        raise RuntimeError("immutable Day2 verifier package unavailable")
    verifier = package / "libexec/heim-pc-nixos-day2/scripts/nixos_day2_provenance.py"
    if verifier.resolve(strict=True) != verifier or _read(path) != raw:
        raise RuntimeError("promotion provenance input changed")
    result = subprocess.run(
        [str((Path(live["booted"]) / "sw/bin/python3").resolve(strict=True)),
         "-I", "-B", str(verifier), str(path), "--booted-ancestor"],
        cwd="/", env=_subprocess_environment(repo), capture_output=True,
        timeout=120, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("independent booted-build provenance verification failed")
    proof = _json_bytes(result.stdout)
    expected = {
        "schema_version": 1, "kind": "heim_pc.day2_verified_build_provenance",
        "source_revision": build["source_revision"],
        "system_closure": live["booted"],
        "build_receipt_sha256": hashlib.sha256(raw).hexdigest(),
        "activation_authorized": False,
    }
    if (type(proof.get("schema_version")) is not int
            or proof.get("activation_authorized") is not False
            or any(proof.get(k) != v for k, v in expected.items())
            or not isinstance(proof.get("verified_predicate_sha256"), str)
            or not _SHA.fullmatch(proof["verified_predicate_sha256"])
            or _read(path) != raw or _live_boot_identity() != live):
        raise RuntimeError("booted-build provenance binding mismatch")
    return proof


def _promotion_source_archive_digest(repo: Path, live: dict[str, str], revision: str) -> str:
    """Hash the exact historical Git source archive, not today's main or worktree."""
    if not _REV.fullmatch(revision):
        raise ValueError("invalid staged source revision")
    git = (Path(live["booted"]) / "sw/bin/git").resolve(strict=True)
    env = {**_subprocess_environment(repo), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_ATTR_NOSYSTEM": "1"}
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(
            [str(git), "-C", str(repo), "archive", "--format=tar", revision],
            cwd="/", env=env, stdout=output, stderr=subprocess.PIPE,
            timeout=30, check=False,
        )
        size = output.tell()
        if result.returncode != 0 or not 0 < size <= 256 * 1024 * 1024:
            raise RuntimeError("exact promotion source archive unavailable")
        output.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: output.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verified_promotion_build_binding(repo: Path, receipts: Path,
                                      live: dict[str, str], staging: dict[str, Any]) -> dict[str, Any]:
    """Resolve and verify technical promotion inputs; never grant authority.

    Used only for an explicitly requested promotion evidence observation.
    An ordinary boot observer remains inexpensive and non-authorizing.
    """
    try:
        selected = _staged_build_receipt(receipts, staging)
        if selected is None:
            return {"status": "build_receipt_required"}
        path, raw, build = selected
        binding = _promotion_build_projection(path, raw, build)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
        return {"status": "receipt_inventory_reconciliation_required",
                "error_type": type(exc).__name__}
    try:
        proof = _verify_booted_promotion_provenance(repo, live, path, raw, build)
        source_digest = _promotion_source_archive_digest(repo, live, build["source_revision"])
        if (_read(path) != raw or _live_boot_identity() != live
                or _staged_build_receipt(receipts, staging) != selected):
            raise ReceiptInventoryError("promotion evidence changed during verification")
        return {**binding, "status": "verified", "provenance_verified": True,
                "provenance": proof, "source_artifact_sha256": source_digest,
                "observed_boot_id": live["boot_id"], "promotion_authorized": False}
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        return {**binding, "status": "promotion_evidence_unconfirmed",
                "error_type": type(exc).__name__}


def _prepare_observation(repo: Path, live: dict[str, str], raw: bytes,
                         staging: dict[str, Any]) -> dict[str, Any]:
    prepare = Path(live["booted"]) / "sw/bin/heim-pc-nixos-day2-prepare"
    request = {
        "staging_receipt_text": raw.decode("utf-8"),
        "expected_staging_receipt_sha256": _canonical_digest(staging),
        "reserved_target": "host:heim-pc",
    }
    outcome = subprocess.run(
        [str(prepare), "prepare-observation"], input=json.dumps(request).encode(),
        cwd="/", env=_subprocess_environment(repo), capture_output=True,
        timeout=30, check=False,
    )
    if outcome.returncode != 0:
        raise RuntimeError("immutable post-boot preparation rejected staging receipt")
    return _json_bytes(outcome.stdout)


def _observation_argv(prepared: dict[str, Any], live: dict[str, str],
                      staging: dict[str, Any]) -> list[str]:
    request_id = staging["request_id"]
    digest = _canonical_digest(staging)
    unit = "heim-pc-nixos-day2-" + request_id + ".service"
    prefix = [
        str((Path(live["booted"]) / "sw/bin/systemd-run").resolve(strict=True)),
        "--system", "--wait", "--collect", "--pipe", "--unit=" + unit,
        "--property=Type=exec", "--property=Slice=system.slice",
        "--property=Restart=no", "--property=KillMode=mixed",
        "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity", "--",
        str((Path(live["booted"]) / "sw/bin/heim-pc-nixos-activation-executor").resolve(strict=True)),
        "observe-next-boot", "--request-id", request_id,
        "--expected-staging-receipt-sha256", digest,
        "--expected-target", "host:heim-pc", "--request-bundle-json",
    ]
    argv = prepared.get("argv")
    if (not isinstance(argv, list) or not all(isinstance(x, str) for x in argv)
            or len(argv) != len(prefix) + 1 or argv[:-1] != prefix
            or _json_bytes(argv[-1].encode()) != {"staging-receipt.json": staging}
            or prepared.get("request_id") != request_id or prepared.get("unit") != unit
            or prepared.get("cwd") != "/" or prepared.get("timeout_seconds") != 3600
            or prepared.get("staging_receipt_sha256") != digest
            or prepared.get("preflight_boot_id") != live["boot_id"]
            or any(prepared.get(key) is not False for key in (
                "boot_identity_established", "persistent_promotion_authorized",
                "activation_authorized", "effect_started"))):
        raise RuntimeError("native post-boot command is outside the fixed observer protocol")
    return argv


def _validated_observation(response: dict[str, Any], staging: dict[str, Any],
                           live: dict[str, str]) -> dict[str, Any]:
    if response.get("success") is not True or not isinstance(response.get("broker_response"), dict):
        raise RuntimeError("native post-boot observation unconfirmed")
    result = _json_bytes(response["broker_response"]["stdout"].encode())
    return _validate_observation(result, staging, live)


def _validate_observation(result: dict[str, Any], staging: dict[str, Any],
                          live: dict[str, str]) -> dict[str, Any]:
    state = dict(staging["boot_state_after"], current=live["booted"],
                 booted=live["booted"], oneshot=None)
    expected = {
        "schema_version": 1, "kind": "heim_pc.nixos_next_boot_observation_v1",
        "result": "observed", "request_id": staging["request_id"],
        "staging_request_id": staging["request_id"],
        "staging_receipt_sha256": _canonical_digest(staging),
        "target": "host:heim-pc", "system_closure": live["booted"],
        "staging_boot_id": staging["staging_boot_id"],
        "observed_boot_id": live["boot_id"], "selected_entry": staging["candidate_entry"],
        "boot_state": state, "persistent_state_kind": _PERSISTENT_STATE_KIND,
        "persistent_state_sha256": _canonical_digest({
            "schema_version": 2, "kind": _PERSISTENT_STATE_KIND,
            "target": "host:heim-pc", "boot_state": state,
        }),
        "boot_identity_established": True, "application_health_established": False,
        "independent_runtime_readback_established": False,
        "persistent_promotion_authorized": False,
    }
    observed_at = datetime.fromisoformat(result["observed_at"].replace("Z", "+00:00"))
    age = (datetime.now(timezone.utc) - observed_at).total_seconds()
    if (type(result.get("schema_version")) is not int or not 0 <= age <= 300
            or any(result.get(key) != value for key, value in expected.items())
            or any(result.get(key) is not value for key, value in expected.items()
                   if isinstance(value, bool))
            or result.get("receipt_sha256") != _canonical_digest(
                {k: v for k, v in result.items() if k != "receipt_sha256"})):
        raise RuntimeError("native post-boot observation binding mismatch")
    return result


def _prepare_promotion(repo: Path, live: dict[str, str], receipt_raw: bytes,
                       staging_raw: bytes, observation: dict[str, Any],
                       binding: dict[str, Any], authority: dict[str, Any],
                       expected_authority_sha256: str) -> dict[str, Any]:
    """Compile the exact booted promotion request; never issue authority.

    Only an independently authorized, reserved caller may supply the authority
    binding. The technical evidence returned by observe() is not that authority.
    This adapter has no public mutation ingress.
    """
    build = _json_bytes(receipt_raw)
    staging = _json_bytes(staging_raw)
    _validate_promotion_inputs(live, receipt_raw, build, staging, observation,
                               binding, authority, expected_authority_sha256)
    prepare = Path(live["booted"]) / "sw/bin/heim-pc-nixos-day2-prepare"
    request = {
        "receipt_text": receipt_raw.decode("utf-8"),
        "authority_text": json.dumps(authority, sort_keys=True),
        "staging_receipt_text": staging_raw.decode("utf-8"),
        "observation_text": json.dumps(observation, sort_keys=True),
        "expected_authority_sha256": expected_authority_sha256,
        "expected_source_artifact_sha256": binding["source_artifact_sha256"],
        "expected_staging_receipt_sha256": _canonical_digest(staging),
        "expected_observation_sha256": _canonical_digest(observation),
        "reserved_target": "host:heim-pc",
    }
    outcome = subprocess.run(
        [str(prepare), "prepare-promotion"], input=json.dumps(request).encode(),
        cwd="/", env=_subprocess_environment(repo), capture_output=True,
        timeout=30, check=False,
    )
    if outcome.returncode != 0:
        raise RuntimeError("immutable promotion preparation rejected bound inputs")
    prepared = _json_bytes(outcome.stdout)
    _promotion_argv(prepared, live, build, staging, observation, authority,
                    expected_authority_sha256)
    if _live_boot_identity() != live:
        raise RuntimeError("testboot identity changed during promotion preparation")
    return prepared


def _validate_promotion_inputs(live: dict[str, str], receipt_raw: bytes,
                               build: dict[str, Any], staging: dict[str, Any],
                               observation: dict[str, Any], binding: dict[str, Any],
                               authority: dict[str, Any], expected_authority_sha256: str) -> None:
    # A separately bound authority is mandatory; neither compiler output nor
    # a caller's assertion that the boot was successful can substitute for it.
    if (not isinstance(expected_authority_sha256, str)
            or not _SHA.fullmatch(expected_authority_sha256)
            or not isinstance(authority, dict)
            or _canonical_digest(authority) != expected_authority_sha256):
        raise RuntimeError("independently bound promotion authority required")
    if (live["current"] != live["booted"] or live["profile"] != live["booted"]
            or live["approved"] == live["booted"] or live["boot_id"] == staging.get("staging_boot_id")):
        raise RuntimeError("promotion requires exact unapproved testboot")
    # Reuse the existing native observer contract, including its age and
    # self-digest checks. This is structural validation, not authentication.
    _validate_observation(observation, staging, live)
    expected_binding = {
        "status": "verified", "provenance_verified": True,
        "promotion_authorized": False, "observed_boot_id": live["boot_id"],
        "receipt_sha256": _canonical_digest(build),
        "receipt_file_sha256": hashlib.sha256(receipt_raw).hexdigest(),
        "source_revision": staging["source_revision"], "system_closure": live["booted"],
    }
    if (any(binding.get(key) != value for key, value in expected_binding.items())
            or binding.get("provenance_verified") is not True
            or binding.get("promotion_authorized") is not False
            or not isinstance(binding.get("source_artifact_sha256"), str)
            or not _SHA.fullmatch(binding["source_artifact_sha256"])
            or build.get("activation_authorized") is not False
            or build.get("source_revision") != staging["source_revision"]
            or build.get("system_closure") != live["booted"]
            or staging.get("build_receipt_sha256") != expected_binding["receipt_sha256"]):
        raise RuntimeError("independently verified staged build binding required")
    proof = binding.get("provenance")
    if (not isinstance(proof, dict)
            or proof.get("kind") != "heim_pc.day2_verified_build_provenance"
            or proof.get("activation_authorized") is not False
            or proof.get("source_revision") != build["source_revision"]
            or proof.get("system_closure") != live["booted"]
            or proof.get("build_receipt_sha256") != expected_binding["receipt_file_sha256"]
            or not isinstance(proof.get("verified_predicate_sha256"), str)
            or not _SHA.fullmatch(proof["verified_predicate_sha256"])):
        raise RuntimeError("booted promotion provenance is not bound")
    expected = {
        "schema_version": 2, "kind": "heim_pc.nixos_persistent_promotion_authority_v2",
        "effect_class": "persistent-promotion", "target": "host:heim-pc", "source_revision": build["source_revision"],
        "source_artifact_sha256": binding["source_artifact_sha256"],
        "system_closure": live["booted"], "prior_closure": live["approved"],
        "prior_persistent_state_sha256": observation["persistent_state_sha256"],
        "build_receipt_sha256": _canonical_digest(build),
        "control_release_digest": build["control_release_set"]["digest"],
    }
    if (type(authority.get("schema_version")) is not int
            or any(authority.get(key) != value for key, value in expected.items())):
        raise RuntimeError("promotion authority does not bind tested target")
    try:
        issued = datetime.fromisoformat(authority["issued_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(authority["expires_at"].replace("Z", "+00:00"))
        if (not issued <= datetime.now(timezone.utc) < expires
                or not 0 < (expires - issued).total_seconds() <= 7200):
            raise ValueError("outside authority window")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError("promotion authority not currently valid") from exc


def _promotion_argv(prepared: dict[str, Any], live: dict[str, str],
                    build: dict[str, Any], staging: dict[str, Any],
                    observation: dict[str, Any], authority: dict[str, Any],
                    authority_digest: str) -> list[str]:
    """Accept only the existing immutable compiler's exact promotion protocol."""
    argv = prepared.get("argv")
    request_id = prepared.get("request_id")
    if (not isinstance(request_id, str)
            or not re.fullmatch(r"promote-[0-9a-f]{48}", request_id)
            or not isinstance(argv, list) or not all(isinstance(x, str) for x in argv)):
        raise RuntimeError("native promotion manager request invalid")
    unit = "heim-pc-nixos-day2-" + request_id + ".service"
    prefix = [
        str((Path(live["booted"]) / "sw/bin/systemd-run").resolve(strict=True)),
        "--system", "--wait", "--collect", "--pipe", "--unit=" + unit,
        "--property=Type=exec", "--property=Slice=system.slice",
        "--property=Restart=no", "--property=KillMode=mixed",
        "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity", "--",
        str((Path(live["booted"]) / "sw/bin/heim-pc-nixos-activation-executor").resolve(strict=True)),
    ]
    if (prepared.get("unit") != unit or prepared.get("cwd") != "/"
            or prepared.get("timeout_seconds") != 3600
            or prepared.get("preflight_boot_id") != live["boot_id"]
            or prepared.get("observation_sha256") != _canonical_digest(observation)
            or any(prepared.get(key) is not False for key in (
                "activation_authorized", "persistent_promotion_authorized",
                "functional_acceptance_established", "effect_started"))
            or argv[:len(prefix)] != prefix or len(argv) != len(prefix) + 19):
        raise RuntimeError("native promotion command outside fixed protocol")
    bundle = _json_bytes(argv[-1].encode())
    plan = bundle.get("plan.json")
    if (set(bundle) != {"build-receipt.json", "authority.json", "plan.json", "staging-receipt.json"}
            or bundle.get("build-receipt.json") != build
            or bundle.get("authority.json") != authority
            or bundle.get("staging-receipt.json") != staging
            or not isinstance(plan, dict)
            or type(plan.get("schema_version")) is not int or plan["schema_version"] != 2
            or plan.get("kind") != "heim_pc.nixos_persistent_promotion_plan_v2"
            or plan.get("effect_class") != "persistent-promotion"
            or plan.get("executor_authority") != "successor-task-typed-persistent-promotion-only"
            or any(plan.get(key) != authority.get(key) for key in (
                "target", "source_revision", "source_artifact_sha256", "system_closure",
                "prior_closure", "build_receipt_sha256", "control_release_digest",
                "prior_persistent_state_sha256", "recovery_path", "issued_at", "expires_at"))
            or plan.get("authority_sha256") != authority_digest
            or any(plan.get(key) is not False for key in (
                "source_reevaluation_allowed", "branch_resolution_allowed",
                "lock_resolution_allowed", "remote_input_resolution_allowed"))):
        raise RuntimeError("native promotion request bundle binding mismatch")
    digest = _canonical_digest(plan)
    binding = [
        "--request-id", request_id,
        "--expected-build-receipt-sha256", _canonical_digest(build),
        "--expected-authority-sha256", authority_digest,
        "--expected-plan-sha256", digest, "--expected-target", "host:heim-pc",
        "--expected-source-artifact-sha256", authority["source_artifact_sha256"],
        "--expected-staging-receipt-sha256", _canonical_digest(staging),
        "--expected-observed-boot-id", live["boot_id"],
    ]
    if (request_id != "promote-" + digest[:48] or prepared.get("plan_sha256") != digest
            or argv != [*prefix, "execute-persistent-promotion", *binding, "--request-bundle-json", argv[-1]]
            or prepared.get("readback_argv") != [*prefix, "read-promotion-receipt", *binding]):
        raise RuntimeError("native promotion exact dispatch binding mismatch")
    return argv


def _promotion_expected_result(prepared: dict[str, Any], live: dict[str, str],
                               authority: dict[str, Any], staging: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1, "kind": "heim_pc.nixos_activation_runtime_execution_v1",
        "result": "executed", "operation": "persistent-promotion", "mode": "boot-critical-approved",
        "request_id": prepared["request_id"], "target": "host:heim-pc",
        "source_revision": authority["source_revision"], "system_closure": live["booted"],
        "prior_closure": live["approved"], "build_receipt_sha256": authority["build_receipt_sha256"],
        "authority_sha256": _canonical_digest(authority), "plan_sha256": prepared["plan_sha256"],
        "staging_receipt_sha256": _canonical_digest(staging), "boot_id": live["boot_id"],
        "pre_persistent_state_sha256": authority["prior_persistent_state_sha256"],
        "named_approved_promoted": True, "profile_mutated": False,
        "transaction_gc_roots_released": True, "final_activation_receipt_established": False,
        "independent_runtime_readback_established": False,
        "persistent_state_observation_provenance_established": False,
    }



def _validate_promotion_receipt(response: dict[str, Any], expected: dict[str, Any]) -> dict[str, Any]:
    if response.get("success") is not True or not isinstance(response.get("broker_response"), dict):
        raise RuntimeError("native promotion response unconfirmed")
    result = _json_bytes(response["broker_response"]["stdout"].encode())
    if (type(result.get("schema_version")) is not int
            or any(result.get(key) != value for key, value in expected.items())
            or any(result.get(key) is not value for key, value in expected.items()
                   if isinstance(value, bool))
            or result.get("receipt_sha256") != _canonical_digest(
                {k: v for k, v in result.items() if k != "receipt_sha256"})):
        raise RuntimeError("native promotion result does not bind original request")
    return result


def _validated_promotion_result(response: dict[str, Any], prepared: dict[str, Any],
                                live: dict[str, str], authority: dict[str, Any],
                                staging: dict[str, Any]) -> dict[str, Any]:
    return _validate_promotion_receipt(response, _promotion_expected_result(
        prepared, live, authority, staging))


def _promotion_locator_path(receipts: Path, boot_id: str) -> Path:
    if not isinstance(boot_id, str) or not _BOOT_ID.fullmatch(boot_id):
        raise ValueError("invalid promotion boot identity")
    return receipts / ("promotion-request-" + boot_id + ".json")


def _promotion_locator(live: dict[str, str], authority: dict[str, Any],
                       staging: dict[str, Any], prepared: dict[str, Any]) -> dict[str, Any]:
    # Only the historical expected result, not an authority document or a
    # runnable command. On restart the only permitted use is root readback.
    return {"schema_version": 1, "kind": "heim_pc.promotion_readback_locator",
            "expected_result": _promotion_expected_result(prepared, live, authority, staging),
            "source_artifact_sha256": authority["source_artifact_sha256"],
            "recovery_closure": live["recovery"]}


def _promotion_manager_prefix(closure: str, request_id: str) -> tuple[str, list[str]]:
    if (not _HEIM_CLOSURE.fullmatch(closure)
            or not re.fullmatch(r"(?:promote|observe)-[0-9a-f]{48}", request_id)):
        raise RuntimeError("invalid native promotion manager identity")
    unit = "heim-pc-nixos-day2-" + request_id + ".service"
    return unit, [
        str((Path(closure) / "sw/bin/systemd-run").resolve(strict=True)),
        "--system", "--wait", "--collect", "--pipe", "--unit=" + unit,
        "--property=Type=exec", "--property=Slice=system.slice",
        "--property=Restart=no", "--property=KillMode=mixed",
        "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity", "--",
        str((Path(closure) / "sw/bin/heim-pc-nixos-activation-executor").resolve(strict=True)),
    ]


def _promotion_readback(locator: dict[str, Any], live: dict[str, str]) -> tuple[dict[str, Any], list[str]]:
    """Compile only read-promotion-receipt from a retained, nonauthorizing locator."""
    expected = locator.get("expected_result")
    if (set(locator) != {"schema_version", "kind", "expected_result", "source_artifact_sha256", "recovery_closure"}
            or type(locator.get("schema_version")) is not int or locator["schema_version"] != 1
            or locator.get("kind") != "heim_pc.promotion_readback_locator"
            or locator.get("recovery_closure") != live["recovery"]
            or not isinstance(expected, dict)):
        raise RuntimeError("invalid promotion readback locator")
    fixed = {
        "schema_version": 1, "kind": "heim_pc.nixos_activation_runtime_execution_v1",
        "result": "executed", "operation": "persistent-promotion", "mode": "boot-critical-approved",
        "target": "host:heim-pc", "system_closure": live["booted"], "boot_id": live["boot_id"],
        "named_approved_promoted": True, "profile_mutated": False,
        "transaction_gc_roots_released": True, "final_activation_receipt_established": False,
        "independent_runtime_readback_established": False,
        "persistent_state_observation_provenance_established": False,
    }
    hashes = ("build_receipt_sha256", "authority_sha256", "plan_sha256",
              "staging_receipt_sha256", "pre_persistent_state_sha256")
    if (set(expected) != set(fixed) | set(hashes) | {"request_id", "source_revision", "prior_closure"}
            or any(expected.get(k) != v or (isinstance(v, bool) and expected.get(k) is not v)
                   for k, v in fixed.items())
            or type(expected["schema_version"]) is not int
            or any(not isinstance(expected.get(k), str) or not _SHA.fullmatch(expected[k]) for k in hashes)
            or not isinstance(locator.get("source_artifact_sha256"), str)
            or not _SHA.fullmatch(locator["source_artifact_sha256"])
            or not isinstance(expected.get("source_revision"), str)
            or not _REV.fullmatch(expected["source_revision"])
            or not isinstance(expected.get("prior_closure"), str)
            or not _HEIM_CLOSURE.fullmatch(expected["prior_closure"])
            or expected["prior_closure"] == live["booted"]
            or live["approved"] not in (expected["prior_closure"], live["booted"])
            or live["current"] != live["booted"] or live["profile"] != live["booted"]
            or expected.get("request_id") != "promote-" + expected["plan_sha256"][:48]):
        raise RuntimeError("promotion locator does not bind current tested boot")
    unit, prefix = _promotion_manager_prefix(live["booted"], expected["request_id"])
    argv = [
        *prefix, "read-promotion-receipt", "--request-id", expected["request_id"],
        "--expected-build-receipt-sha256", expected["build_receipt_sha256"],
        "--expected-authority-sha256", expected["authority_sha256"],
        "--expected-plan-sha256", expected["plan_sha256"], "--expected-target", "host:heim-pc",
        "--expected-source-artifact-sha256", locator["source_artifact_sha256"],
        "--expected-staging-receipt-sha256", expected["staging_receipt_sha256"],
        "--expected-observed-boot-id", live["boot_id"],
    ]
    return {"unit": unit, "request_id": expected["request_id"]}, argv


def _forget_unsent_locator(path: Path, raw: bytes) -> None:
    if _read(path) != raw:
        raise RuntimeError("promotion locator changed before unsent cleanup")
    path.unlink()
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _dispatch_bound_promotion(
    operator: Any, privileged: Any, repo: Path, receipts: Path,
    live: dict[str, str], build_path: Path, staging_path: Path,
    observation: dict[str, Any], authority: dict[str, Any],
    expected_authority_sha256: str, owner: str, snapshots: list[dict[str, Any]],
    verify_admission: Callable[..., None], *,
    verified_binding: dict[str, Any] | None = None, dispatch_state: Any = None,
) -> dict[str, Any]:
    """Internal integration seam for an already independently authorized promotion.

    The canonical caller must retain the host/receipt lease, independently
    establish functional acceptance for this boot, and bind the authority
    before invoking this seam. verify_admission must recheck the independent
    acceptance and authority against the exact resolved inputs; it is not an
    MCP parameter. The live host and receipt leases are checked separately.
    A known effect is never made unknown by a failed operator-side copy.
    """
    if not callable(verify_admission):
        raise PermissionError("independent promotion admission required")
    keys = {"host:heim-pc", "path:" + str(receipts.parent)}
    if (not isinstance(snapshots, list) or len(snapshots) != len(keys)
            or any(not isinstance(item, dict) or item.get("owner_id") != owner
                   or item.get("resource_key") not in keys
                   or type(item.get("expires_at_unix")) is not int for item in snapshots)
            or {item["resource_key"] for item in snapshots} != keys):
        raise PermissionError("exact promotion lease required")
    expected_leases = {item["resource_key"]: item for item in snapshots}

    def require_lease() -> None:
        if (min(item["expires_at_unix"] for item in snapshots) <= datetime.now(timezone.utc).timestamp()
                or resources.inspect_resources(sorted(keys)) != expected_leases):
            raise PermissionError("promotion lease absent, expired or changed")

    operator._require_operator_mutation("power_execute", host="heim-pc")
    require_lease()
    if _live_boot_identity() != live:
        raise RuntimeError("testboot changed before promotion preparation")
    receipt_raw, staging_raw = _read(build_path), _read(staging_path)
    build, staging = _json_bytes(receipt_raw), _json_bytes(staging_raw)
    if _staged_boot_receipt(receipts, live) != (staging_path, staging_raw, staging):
        raise RuntimeError("exact retained staging receipt required")
    binding = (verified_binding if verified_binding is not None else
               _verified_promotion_build_binding(repo, receipts, live, staging))
    if binding.get("receipt_path") != str(build_path):
        raise RuntimeError("exact retained build receipt required")
    verify_admission(live, binding, observation, authority, expected_authority_sha256)
    prepared = _prepare_promotion(repo, live, receipt_raw, staging_raw, observation,
                                  binding, authority, expected_authority_sha256)

    def require_unchanged() -> None:
        require_lease()
        verify_admission(live, binding, observation, authority, expected_authority_sha256)
        if (_live_boot_identity() != live or _read(build_path) != receipt_raw
                or _read(staging_path) != staging_raw):
            raise RuntimeError("promotion input or testboot changed before dispatch")
        _validate_promotion_inputs(live, receipt_raw, build, staging, observation,
                                   binding, authority, expected_authority_sha256)
        operator._require_operator_mutation("power_execute", host="heim-pc")
        require_lease()

    def invoke(argv: list[str], timeout: int, justification: str,
               dispatch_state: Any = None) -> dict[str, Any]:
        try:
            response = privileged._run_power_command(
                argv=argv, cwd="/", timeout_seconds=timeout, justification=justification,
                dispatch_state=dispatch_state)
            return response if isinstance(response, dict) else {"success": False}
        except Exception as exc:
            return {"success": False, "error_type": type(exc).__name__}

    def parse(response: dict[str, Any]) -> dict[str, Any] | None:
        try:
            return _validated_promotion_result(response, prepared, live, authority, staging)
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError):
            return None

    require_lease()
    argv = _promotion_argv(prepared, live, build, staging, observation,
                           authority, expected_authority_sha256)
    # Retain exact readback identity before any broker send. This is a
    # historical locator, never an authorization or executable request.
    locator = _promotion_locator(live, authority, staging, prepared)
    locator_path = _promotion_locator_path(receipts, live["boot_id"])
    locator_raw = _canonical_bytes(locator)
    _publish_exact(locator_path, locator_raw, exclusive=True)
    try:
        require_unchanged()
        dispatch = dispatch_state if dispatch_state is not None else privileged._PowerDispatchState()
    except Exception:
        # We have not called the broker yet; only remove our own exact locator.
        require_lease()
        _forget_unsent_locator(locator_path, locator_raw)
        raise
    response = invoke(argv, 3600, "Execute independently authorized exact tested Heim-PC promotion.",
                      dispatch)
    result = {
        "status": "promotion_unconfirmed", "success": False, "effect_started": None,
        "effect_attempted": dispatch.attempted is not False,
        "request_id": prepared["request_id"], "broker_request_id": response.get("request_id"),
        "final_activation_receipt_established": False,
        "recovery_binding": {
            "request_id": prepared["request_id"], "target": "host:heim-pc",
            "system_closure": live["booted"], "observed_boot_id": live["boot_id"],
            "build_receipt_sha256": _canonical_digest(build),
            "staging_receipt_sha256": _canonical_digest(staging),
            "authority_sha256": expected_authority_sha256,
            "source_artifact_sha256": authority["source_artifact_sha256"],
            "plan_sha256": prepared["plan_sha256"],
        },
    }
    if dispatch.attempted is False:
        cleanup = False
        try:
            require_lease()
            _forget_unsent_locator(locator_path, locator_raw)
            cleanup = True
        except (OSError, RuntimeError, PermissionError):
            pass
        return {**result, "status": "promotion_not_started", "effect_started": False,
                "reconciliation_required": not cleanup, "unsent_locator_removed": cleanup,
                "broker_diagnostic": _broker_failure_diagnostic(response)}
    receipt = parse(response)
    if receipt is None:
        # Never dispatch the promotion again. Only PID 1's collection of the
        # exact service permits its same-name, effect-free receipt readback.
        manager = _observe_stage_manager(prepared, {"prior_closure": live["booted"]})
        result.update(manager_observation=manager, readback_attempted=False,
                      broker_diagnostic=_broker_failure_diagnostic(response))
        if manager["state"] == "collected":
            try:
                # The original authority may have expired or Approved may
                # have changed due to the actual effect. Readback is not a
                # second promotion; only require the same boot, current
                # operator policy and the caller's retained coordination.
                require_lease()
                if _live_boot_identity()["boot_id"] != live["boot_id"]:
                    raise RuntimeError("tested boot changed before promotion readback")
                operator._require_operator_mutation("power_execute", host="heim-pc")
                result["readback_attempted"] = True
                observed = invoke(prepared["readback_argv"], 60,
                                  "Read original root-owned promotion receipt; no mutation retry.")
                receipt = parse(observed)
                result["readback_broker_diagnostic"] = _broker_failure_diagnostic(observed)
                if receipt is not None:
                    result["recovered_promotion_readback"] = True
            except Exception as exc:
                result["readback_error_type"] = type(exc).__name__
    if receipt is None:
        return {**result, "reconciliation_required": True}

    # The effect is known. The copy is not authority and must preserve the
    # original validated object, even if the durable copy fails.
    result.update(status="promotion_executed", success=True, effect_started=True,
                  reconciliation_required=False, promotion_receipt=receipt)
    try:
        require_lease()
        content = json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode()
        target = _publish(receipts, content, promotion_sha256=receipt["receipt_sha256"])
    except Exception as exc:
        result.update(promotion_receipt_persisted=False,
                      promotion_receipt_persistence_error_type=type(exc).__name__)
    else:
        result.update(promotion_receipt_persisted=True,
                      promotion_receipt_path=str(target),
                      promotion_receipt_file_sha256=hashlib.sha256(content).hexdigest())
    # Final functional acceptance and the distinct native persistent-state
    # observer are still required. This result proves only the executor effect.
    return result


PROMOTE_OPERATION = "native-nix-day2-promote"
_PROMOTE_CONFIRMATION = "accept-and-promote-current-testboot"
_RECONCILE_CONFIRMATION = "reconcile-current-testboot"


def promotion_plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    if parameters not in (None, {}, {"confirmation": _PROMOTE_CONFIRMATION},
                           {"confirmation": _RECONCILE_CONFIRMATION}):
        raise ValueError("native promotion requires exact action intent")
    return {
        "name": PROMOTE_OPERATION,
        "description": "Promote an independently verified Heim-PC testboot through authenticated owner admission, or reconcile its original receipt.",
        "parameter_names": ["confirmation (accept-and-promote-current-testboot or reconcile-current-testboot)"],
        "effect": "boot_critical",
        "steps": ["require existing power capability and reserve exact host and receipt resources",
                  "reconcile an existing same-boot request without replay",
                  "require authenticated primary-operator admission and independently verify the exact testboot, provenance and functional readiness",
                  "retain original execution receipt and separately observe Approved state"],
        "reboot": False,
        "does_not_establish": ["promotion authority from trusted-owner policy or action intent alone",
                               "authority from plan output", "external platform publication",
                               "feature-specific functional acceptance"],
    }


def _boot_ingress_identity(live: dict[str, str]) -> str:
    """Check the user manager's loaded paths, not just files left on disk.

    A successful signed snapshot may come from an emergency runtime drop-in.
    Keep that path available for recovery, but never promote on its strength.
    """
    booted = Path(live["booted"])
    unit = "grabowski-transport-ingress.service"
    fields = ("Id", "LoadState", "ActiveState", "SubState", "Transient",
              "NeedDaemonReload", "FragmentPath", "DropInPaths", "InvocationID", "MainPID")
    try:
        result = subprocess.run(
            [str(booted / "sw/bin/systemctl"), "--user", "show", "--no-pager",
             "--property=" + ",".join(fields), unit],
            env={"LC_ALL": "C", "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}"},
            capture_output=True, text=True, timeout=5, check=True,
        )
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise RuntimeError("boot ingress observation unavailable") from exc
    props: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in fields or key in props:
            raise RuntimeError("invalid boot ingress observation")
        props[key] = value
    expected = {"Id": unit, "LoadState": "loaded", "ActiveState": "active",
                "SubState": "running", "Transient": "no", "NeedDaemonReload": "no"}
    if (set(props) != set(fields) or any(props[k] != v for k, v in expected.items())
            or not re.fullmatch(r"[1-9][0-9]*", props["MainPID"])
            or not re.fullmatch(r"[0-9a-f]{32}", props["InvocationID"])
            or props["InvocationID"] == "0" * 32):
        raise RuntimeError("boot ingress is not active and current")
    dropins = props["DropInPaths"].split()
    targets = []
    for path in (props["FragmentPath"], *dropins):
        if (not path.startswith("/") or "\\" in path or ".." in Path(path).parts
                or path.startswith(("/run/", "/var/run/", "/tmp/"))):
            raise RuntimeError("temporary or ambiguous boot ingress unit configuration")
        try:
            target = Path(path).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise RuntimeError("unresolved boot ingress unit configuration") from exc
        if str(target).startswith(("/run/", "/var/run/", "/tmp/")):
            raise RuntimeError("temporary boot ingress unit target")
        targets.append(str(target))
    # systemd resolves the unit directory but keeps the final drop-in symlink.
    declared = booted / "etc/systemd/user" / (unit + ".d") / "overrides.conf"
    if declared.is_symlink() or declared.exists():
        if str(declared.parent.resolve(strict=True) / declared.name) not in dropins:
            raise RuntimeError("booted ingress override is not loaded")
    # Reloading the manager can drop a runtime override from DropInPaths
    # without replacing its running process. Check the generation's existing
    # interpreter projection when usable, preserving the independent fallback.
    selector = Path("/run/systemd/generator/grabowski-operator.service.d/ingress-python")
    selected = None
    try:
        try:
            candidate = os.readlink(selector)
        except FileNotFoundError:
            candidate = None
        if candidate and os.access(candidate, os.X_OK):
            selected = candidate
            prefix = os.fsencode(selected) + b"\0-I\0-B\0-m\0grabowski_transport_ingress\0"
            with (Path("/proc") / props["MainPID"] / "cmdline").open("rb") as stream:
                if stream.read(len(prefix)) != prefix:
                    raise RuntimeError("boot ingress does not match the selected interpreter")
    except OSError as exc:
        raise RuntimeError("boot ingress process observation unavailable") from exc
    return _canonical_digest({"loaded": props, "targets": targets, "selected": selected})


def _functional_promotion_acceptance(live: dict[str, str]) -> dict[str, Any]:
    """Reuse current runtime/recovery and the existing signed client observation.

    A healthy local process alone is not functional acceptance. Require the
    independently executed signed loopback tools/list observation for this
    serving release/process and actual recovery readiness. External platform
    catalog publication is not inferred from that observation.
    """
    import grabowski_mcp as base
    import grabowski_recovery as recovery
    import grabowski_serving_process as serving_process
    if _live_boot_identity() != live:
        raise RuntimeError("boot changed before functional acceptance")
    status = base.grabowski_status(view="full")
    runtime = status.get("runtime", {})
    integrity = runtime.get("integrity", {})
    contract = status.get("tool_contract", {})
    snapshot = contract.get("client_snapshot", {})
    identity = serving_process.identity(current_release_id=runtime.get("release_id"),
                                        current_repo_head=runtime.get("repo_head"))
    recovery_status = recovery.grabowski_recovery_status()
    checks = recovery_status.get("checks", {})
    now = int(datetime.now(timezone.utc).timestamp())
    count = contract.get("expected_tool_count")
    created = snapshot.get("created_at_unix")
    expires = snapshot.get("expires_at_unix")
    started = identity.get("process_started_at_unix")
    if (status.get("healthy") is not True or runtime.get("completion_status") != "complete"
            or not isinstance(integrity, dict) or not integrity
            or any(v is not True for v in integrity.values())
            or identity.get("serves_deployed_release") is not True
            or identity.get("process_release_id") != runtime.get("release_id")
            or identity.get("process_repo_head") != runtime.get("repo_head")
            or contract.get("runtime_matches_deployment_contract") is not True
            or type(count) is not int or count <= 0 or contract.get("registered_tool_count") != count
            or snapshot.get("fresh") is not True or snapshot.get("matched") is not True
            or snapshot.get("server_loopback_schema_contract_matches") is not True
            or snapshot.get("server_loopback_complete_schema_observable") is not True
            or snapshot.get("server_loopback_complete_schema_count") != count
            or snapshot.get("client_observed_release_id") != runtime.get("release_id")
            or any(type(v) is not int for v in (started, created, expires))
            or not 0 < started <= created <= now < expires
            or not isinstance(snapshot.get("receipt_sha256"), str)
            or not _SHA.fullmatch(snapshot["receipt_sha256"])
            or recovery_status.get("ready_for_privileged_actions") is not True
            or not isinstance(checks, dict) or not checks
            or any(v is not True for v in checks.values())
            or _live_boot_identity() != live):
        raise RuntimeError("functional acceptance is not independently established for this boot")
    return {
        "boot_id": live["boot_id"], "system_closure": live["booted"],
        "release_id": runtime["release_id"], "repo_head": runtime["repo_head"],
        "process_started_at_unix": started, "snapshot_receipt_sha256": snapshot["receipt_sha256"],
        "snapshot_created_at_unix": created, "snapshot_expires_at_unix": expires, "observed_at_unix": now,
        "tool_count": count, "recovery_checks": sorted(checks),
        "external_platform_publication_established": False,
    }


def _reconcile_promotion(operator: Any, privileged: Any, receipts: Path,
                         live: dict[str, str], require_lease: Callable[[], None]) -> dict[str, Any]:
    path = _promotion_locator_path(receipts, live["boot_id"])
    raw = _read(path)
    locator = _json_bytes(raw)
    prepared, argv = _promotion_readback(locator, live)
    expected = locator["expected_result"]
    result = {"status": "promotion_unconfirmed", "success": False, "effect_started": None,
              "effect_attempted": False, "reconciliation_required": True,
              "request_id": prepared["request_id"], "final_activation_receipt_established": False}
    manager = _observe_stage_manager(prepared, {"prior_closure": live["booted"]})
    if manager["state"] != "collected":
        return {**result, "manager_observation": manager, "readback_attempted": False}
    require_lease()
    operator._require_operator_mutation("power_execute", host="heim-pc")
    if _live_boot_identity() != live or _read(path) != raw:
        raise RuntimeError("promotion readback locator or boot changed")
    try:
        response = privileged._run_power_command(
            argv=argv, cwd="/", timeout_seconds=60,
            justification="Recover original root-owned same-boot promotion receipt; no mutation retry.")
        receipt = _validate_promotion_receipt(response, expected)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return {**result, "readback_attempted": True, "readback_error_type": type(exc).__name__}
    result.update(status="promotion_executed", success=True, effect_started=True,
                  reconciliation_required=False, recovered_promotion_readback=True,
                  promotion_receipt=receipt)
    try:
        require_lease()
        target = _publish(receipts, _canonical_bytes(receipt), promotion_sha256=receipt["receipt_sha256"])
    except Exception as exc:
        result.update(promotion_receipt_persisted=False,
                      promotion_receipt_persistence_error_type=type(exc).__name__)
    else:
        result.update(promotion_receipt_persisted=True, promotion_receipt_path=str(target))
    return result


def _observe_promoted_state(operator: Any, privileged: Any, repo: Path,
                            receipt: dict[str, Any], live: dict[str, str],
                            require_lease: Callable[[], None]) -> dict[str, Any]:
    if (any(live[key] != receipt["system_closure"] for key in ("current", "booted", "profile", "approved"))
            or live["boot_id"] != receipt["boot_id"]
            or receipt["boot_state_after"]["recovery"] != live["recovery"]):
        raise RuntimeError("promoted live state does not match exact execution receipt")
    digest = _canonical_digest(receipt)
    plan_digest = receipt["plan_sha256"]
    request_id = "observe-" + digest[:48]
    unit, prefix = _promotion_manager_prefix(live["booted"], request_id)
    request = {"promotion_receipt_text": _canonical_bytes(receipt).decode(),
               "expected_promotion_receipt_sha256": digest,
               "expected_plan_sha256": plan_digest, "reserved_target": "host:heim-pc"}
    prepare = Path(live["booted"]) / "sw/bin/heim-pc-nixos-day2-prepare"
    run = subprocess.run([str(prepare), "prepare-promotion-observation"],
                         input=_canonical_bytes(request), cwd="/", env=_subprocess_environment(repo),
                         capture_output=True, timeout=30, check=False)
    if run.returncode != 0:
        raise RuntimeError("immutable promotion observer preparation failed")
    prepared = _json_bytes(run.stdout)
    argv = prepared.get("argv")
    expected_argv = [
        *prefix, "observe-approved-promotion", "--request-id", request_id,
        "--expected-promotion-receipt-sha256", digest, "--expected-plan-sha256", plan_digest,
        "--expected-target", "host:heim-pc", "--promotion-receipt-json",
    ]
    if (not isinstance(argv, list) or not all(isinstance(v, str) for v in argv)
            or argv[:-1] != expected_argv or _json_bytes(argv[-1].encode()) != receipt
            or prepared.get("unit") != unit or prepared.get("request_id") != request_id
            or prepared.get("cwd") != "/" or prepared.get("timeout_seconds") != 3600
            or prepared.get("promotion_receipt_sha256") != digest
            or prepared.get("preflight_boot_id") != live["boot_id"]
            or any(prepared.get(k) is not False for k in ("activation_authorized", "effect_started",
                          "final_persistent_promotion_receipt_established"))):
        raise RuntimeError("native promotion observer command outside fixed protocol")
    require_lease()
    operator._require_operator_mutation("power_execute", host="heim-pc")
    if _live_boot_identity() != live:
        raise RuntimeError("promoted boot changed before observation")
    response = privileged._run_power_command(
        argv=argv, cwd="/", timeout_seconds=60,
        justification="Observe exact promoted Approved, EFI default and retained Recovery; no promotion.")
    if response.get("success") is not True or not isinstance(response.get("broker_response"), dict):
        raise RuntimeError("native promotion observer unconfirmed")
    result = _json_bytes(response["broker_response"]["stdout"].encode())
    material = {
        "schema_version": 1, "kind": "heim_pc.nixos_approved_promotion_observation_v1",
        "result": "observed", "request_id": request_id,
        "promotion_receipt_sha256": digest, "plan_sha256": plan_digest,
        "target": "host:heim-pc", "system_closure": live["booted"], "observed_boot_id": live["boot_id"],
        "selected_entry": result.get("selected_entry"), "boot_state": receipt["boot_state_after"],
        "prior_approved_generation": receipt["prior_approved_generation"],
        "promoted_approved_generation": receipt["promoted_approved_generation"],
        "persistent_state_kind": _PERSISTENT_STATE_KIND,
        "persistent_state_sha256": receipt["post_persistent_state_sha256"],
        "observed_at": result.get("observed_at"),
    }
    observed = datetime.fromisoformat(result["observed_at"].replace("Z", "+00:00"))
    executed = datetime.fromisoformat(receipt["executed_at"].replace("Z", "+00:00"))
    state_digest = _canonical_digest({"schema_version": 2, "kind": _PERSISTENT_STATE_KIND,
                                       "target": "host:heim-pc", "boot_state": material["boot_state"]})
    evidence_digest = _canonical_digest(material)
    state = {"schema_version": 2, "kind": "heim_pc.nixos_persistent_state_observation_v2",
             "target": "host:heim-pc", "system_closure": live["booted"],
             "persistent_state_sha256": state_digest, "readback_evidence_sha256": evidence_digest,
             "observed_at": result["observed_at"], "freshness_seconds": 300}
    if (type(result.get("schema_version")) is not int
            or not executed <= observed <= datetime.now(timezone.utc)
            or (datetime.now(timezone.utc) - observed).total_seconds() > 300
            or not isinstance(material["selected_entry"], str) or not material["selected_entry"]
            or state_digest != material["persistent_state_sha256"]
            or any(result.get(k) != v for k, v in material.items())
            or result.get("native_observation_sha256") != evidence_digest
            or result.get("persistent_state_observation") != state
            or any(result.get(k) is not False for k in (
                "independent_runtime_readback_established", "persistent_state_observation_provenance_established",
                "final_persistent_promotion_receipt_established", "application_health_established"))
            or result.get("receipt_sha256") != _canonical_digest(
                {k: v for k, v in result.items() if k != "receipt_sha256"})
            or _live_boot_identity() != live):
        raise RuntimeError("native promotion observation does not bind original receipt and live state")
    require_lease()
    return result


def _observe_staged_boot_under_lease(
    operator: Any, privileged: Any, repo: Path, live: dict[str, str],
    path: Path, raw: bytes, staging: dict[str, Any],
    require_lease: Callable[[], None],
) -> dict[str, Any]:
    """Reuse the existing immutable, non-promoting root observer."""
    require_lease()
    prepared = _prepare_observation(repo, live, raw, staging)
    argv = _observation_argv(prepared, live, staging)
    operator._require_operator_mutation("power_execute", host="heim-pc")
    require_lease()
    if _live_boot_identity() != live or _read(path) != raw:
        raise RuntimeError("native post-boot identity changed before observation")
    response = privileged._run_power_command(
        argv=argv, cwd="/", timeout_seconds=60,
        justification="Observe exact staged Heim-PC boot and preserved fallback; no promotion.")
    observation = _validated_observation(response, staging, live)
    require_lease()
    if _live_boot_identity() != live or _read(path) != raw:
        raise RuntimeError("native post-boot identity changed during observation")
    return observation


# The scheduled client is a trigger, not an owner credential. The previous
# Approved closure must already contain the exact immutable opt-in. A testboot
# cannot grant itself persistent-promotion authority.
_AUTO_PROMOTION_POLICY_PATH = "etc/heim-pc/native-day2-auto-promotion-v1.json"
_AUTO_PROMOTION_POLICY = {
    "kind": "heim_pc.native_day2_auto_promotion",
    "schema_version": 1,
    "target": "host:heim-pc",
    "enabled": True,
}


def _auto_promotion_policy_digest(closure: str) -> str | None:
    if not _HEIM_CLOSURE.fullmatch(closure):
        raise PermissionError("automatic promotion policy closure invalid")
    path = Path(closure) / _AUTO_PROMOTION_POLICY_PATH
    try:
        resolved = path.resolve(strict=True)
    except FileNotFoundError:
        if os.path.lexists(path):
            raise PermissionError("automatic promotion policy link invalid")
        return None
    if not resolved.is_relative_to(Path("/nix/store")):
        raise PermissionError("automatic promotion policy outside immutable store")
    info = resolved.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o222 or info.st_size > 1024):
        raise PermissionError("automatic promotion policy is not root-owned immutable data")
    raw = _read(resolved)
    if raw.strip() != _canonical_bytes(_AUTO_PROMOTION_POLICY):
        raise PermissionError("automatic promotion policy invalid")
    return hashlib.sha256(raw).hexdigest()


def _automatic_promotion_admission(live: dict[str, str]) -> dict[str, Any]:
    if (_live_boot_identity() != live or live["booted"] == live["approved"]
            or live["booted"] == live["recovery"]
            or live["current"] != live["booted"] or live["profile"] != live["booted"]):
        raise PermissionError("automatic promotion requires exact staged testboot")
    approved = _auto_promotion_policy_digest(live["approved"])
    tested = _auto_promotion_policy_digest(live["booted"])
    if approved is None or tested is None:
        raise PermissionError("automatic promotion requires previously Approved owner opt-in")
    return {"admission_kind": "approved-native-owner-policy",
            "target": "host:heim-pc", "boot_id": live["boot_id"],
            "approved_closure": live["approved"], "tested_closure": live["booted"],
            "approved_policy_sha256": approved, "tested_policy_sha256": tested}


def _promotion_observation_path(receipts: Path, boot_id: str) -> Path:
    if not isinstance(boot_id, str) or not _BOOT_ID.fullmatch(boot_id):
        raise ValueError("invalid automatic promotion boot identity")
    return receipts / ("promotion-observation-" + boot_id + ".json")


def _automatic_promotion_observed(receipts: Path, live: dict[str, str]) -> bool:
    # This is a local copy of already validated native evidence, never authority
    # to promote or select another target. The app executor still checks the
    # native boot state independently. Missing copy means reconcile, not replay.
    path = _promotion_observation_path(receipts, live["boot_id"])
    if not os.path.lexists(path):
        return False
    copy = _json_bytes(_read(path))
    execution_id = copy.get("execution_receipt_sha256")
    observed = copy.get("observation")
    if (set(copy) != {"execution_receipt_sha256", "observation"}
            or not isinstance(execution_id, str) or not _SHA.fullmatch(execution_id)
            or not isinstance(observed, dict)):
        raise RuntimeError("automatic promotion observation copy invalid")
    receipt = _json_bytes(_read(receipts / ("promotion-" + execution_id + ".json")))
    locator = _json_bytes(_read(_promotion_locator_path(receipts, live["boot_id"])))
    expected = locator.get("expected_result")
    state = observed.get("boot_state")
    if (not isinstance(expected, dict) or not isinstance(state, dict)
            or receipt.get("receipt_sha256") != execution_id
            or _canonical_digest({k: v for k, v in receipt.items() if k != "receipt_sha256"}) != execution_id
            or any(receipt.get(k) != v for k, v in expected.items())
            or observed.get("receipt_sha256") != _canonical_digest(
                {k: v for k, v in observed.items() if k != "receipt_sha256"})
            or observed.get("kind") != "heim_pc.nixos_approved_promotion_observation_v1"
            or observed.get("result") != "observed"
            or observed.get("promotion_receipt_sha256") != _canonical_digest(receipt)
            or observed.get("plan_sha256") != receipt.get("plan_sha256")
            or observed.get("observed_boot_id") != live["boot_id"]
            or observed.get("target") != "host:heim-pc"
            or observed.get("system_closure") != live["booted"]
            or state != receipt.get("boot_state_after")
            or any(state.get(k) != live["booted"] for k in ("current", "booted", "profile", "approved"))
            or state.get("recovery") != live["recovery"] or state.get("oneshot") is not None
            or not state.get("approved_entry")
            or state.get("default") != state.get("approved_entry")
            or state.get("loader_default") != state.get("approved_entry")):
        raise RuntimeError("automatic promotion observation does not bind current boot")
    return True


def _postboot_alert(live: dict[str, str], status: str, *, error_type: str | None = None) -> None:
    # One bounded alert per boot/status, through the existing outbox. A pending
    # resource or warm-up is not an incident; no new timer or retry ledger.
    try:
        import grabowski_alert_outbox as alerts
        fields = {"operation": "native-day2-postboot", "status": status}
        if error_type is not None:
            fields["error_type"] = error_type
        alerts.enqueue_and_schedule(
            event_class="blocked_operation", producer="native-day2",
            correlation_key=live["boot_id"],
            deduplication_key=status + ":" + (error_type or "none"),
            subject="heim-pc", fields=fields)
    except Exception:
        # Notification failure does not alter promotion authority/evidence.
        return


def _automatic_postboot_promotion(operator: Any, privileged: Any,
                                  live: dict[str, str]) -> dict[str, Any] | None:
    invocation_started = False
    try:
        approved = _auto_promotion_policy_digest(live["approved"])
        tested = _auto_promotion_policy_digest(live["booted"])
        if approved is None and tested is None:
            return None  # preserve legacy/manual releases
        if live["booted"] == live["approved"]:
            receipts = operator.HOME / ".local/state/heim-pc/managed-builds/native-nix/receipts"
            if not os.path.lexists(_promotion_locator_path(receipts, live["boot_id"])):
                return None  # ordinary Approved boot, no promotion work
            if _automatic_promotion_observed(receipts, live):
                return None
            # The original effect may have succeeded before the result reached
            # the client. The existing locator admits readback only.
        elif approved is None:
            return {"status": "day2_owner_bootstrap_required", "effect_started": False}
        elif tested is None:
            # Opting out of persistent promotion must not disable the
            # independent, already guarded application reconciliation.
            return None
        if privileged is None:
            raise PermissionError("automatic postboot executor unavailable")
        invocation_started = True
        outcome = promote(operator, privileged, {"confirmation": _PROMOTE_CONFIRMATION},
                          automatic_policy=True, expected_boot_id=live["boot_id"])
        if (outcome.get("success") is True
                and outcome.get("promotion_effect_confirmed") is True
                and outcome.get("lease_release_verified") is True):
            return {"status": "day2_promotion_completed", "promotion": outcome,
                    "effect_started": outcome.get("effect_started")}
        status = outcome.get("status", "promotion_unconfirmed")
        if status != "resources_busy":
            _postboot_alert(live, status, error_type=outcome.get("error_type"))
        return {"status": "day2_promotion_waiting" if status == "resources_busy"
                else "day2_promotion_blocked", "promotion": outcome,
                "effect_started": outcome.get("effect_started")}
    except (OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
        _postboot_alert(live, "day2_postboot_evidence_invalid", error_type=type(exc).__name__)
        return {"status": "day2_promotion_blocked",
                "effect_started": None if invocation_started else False,
                "reconciliation_required": invocation_started,
                "error_type": type(exc).__name__}


def _promote_authenticated_testboot(
    operator: Any, privileged: Any, repo: Path, receipts: Path,
    live: dict[str, str], owner: str, snapshots: list[dict[str, Any]],
    require_lease: Callable[[], None],
    admit: Callable[[], dict[str, Any]] | None,
    *, automatic_policy: bool = False,
) -> dict[str, Any]:
    """Bind the owner-authorized named operation to independently observed facts.

    Admission is supplied only by the authenticated server handler, never by
    MCP arguments. The authority object is the existing executor protocol's
    exact request binding, not a credential and not a grant derived from its
    own digest. The root-owned broker and executor keep their existing checks.
    """
    if automatic_policy:
        if admit is not None:
            raise PermissionError("automatic admission cannot substitute a connector principal")
        admit = lambda: _automatic_promotion_admission(live)
        admission = admit()
    else:
        if admit is None:
            raise PermissionError("authenticated primary promotion admission required")
        admission = admit()
        if (not isinstance(admission, dict)
                or admission.get("connector_id") != "primary"
                or admission.get("read_only_only") is not False
                or admission.get("policy_enforced") is not True
                or admission.get("policy_mode") not in {"unrestricted", "allowlist"}):
            raise PermissionError("authenticated primary promotion admission with enforced policy required")
    require_lease()
    if (live["current"] != live["booted"] or live["profile"] != live["booted"]
            or live["approved"] == live["booted"]):
        raise RuntimeError("promotion requires exact unapproved testboot")
    selected = _staged_boot_receipt(receipts, live)
    if selected is None:
        return {"status": "staging_receipt_required", "success": False,
                "effect_started": False, "promotion_authorized": False}
    staging_path, staging_raw, staging = selected
    binding = _verified_promotion_build_binding(repo, receipts, live, staging)
    if binding.get("status") != "verified" or binding.get("provenance_verified") is not True:
        return {"status": "promotion_evidence_unconfirmed", "success": False,
                "effect_started": False, "promotion_authorized": False,
                "promotion_build": binding}
    build_path = Path(binding["receipt_path"])
    build_raw = _read(build_path)
    build = _json_bytes(build_raw)
    # Verify the expensive build provenance first, then obtain a fresh boot
    # observation and functional readiness immediately before binding authority.
    observation = _observe_staged_boot_under_lease(
        operator, privileged, repo, live, staging_path, staging_raw, staging,
        require_lease)
    ingress = _boot_ingress_identity(live)
    acceptance = _functional_promotion_acceptance(live)
    require_lease()
    if admit() != admission or _live_boot_identity() != live:
        raise PermissionError("promotion admission or tested boot changed")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    authority = {
        "schema_version": 2, "kind": "heim_pc.nixos_persistent_promotion_authority_v2",
        "effect_class": "persistent-promotion", "target": "host:heim-pc",
        "source_revision": build["source_revision"],
        "source_artifact_sha256": binding["source_artifact_sha256"],
        "system_closure": live["booted"], "prior_closure": live["approved"],
        "prior_persistent_state_sha256": observation["persistent_state_sha256"],
        "build_receipt_sha256": _canonical_digest(build),
        "control_release_digest": build["control_release_set"]["digest"],
        "recovery_path": "retain-approved-and-recovery",
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
    }
    digest = _canonical_digest(authority)
    _validate_promotion_inputs(live, build_raw, build, staging, observation,
                               binding, authority, digest)
    binding_digest = _canonical_digest(binding)
    observation_digest = _canonical_digest(observation)
    # Revalidate the actual policy and current functional identity at the
    # existing pre-dispatch checks. A newly refreshed valid snapshot of the
    # same serving process is fine; a different release or process is not.
    identity_keys = ("boot_id", "system_closure", "release_id", "repo_head",
                     "process_started_at_unix", "tool_count", "recovery_checks")

    def verify_admission(candidate_live, candidate_binding, candidate_observation,
                         candidate_authority, expected_digest):
        require_lease()
        if (admit() != admission or candidate_live != live
                or _canonical_digest(candidate_binding) != binding_digest
                or _canonical_digest(candidate_observation) != observation_digest
                or expected_digest != digest
                or _canonical_digest(candidate_authority) != digest):
            raise PermissionError("promotion admission binding changed")
        current = _functional_promotion_acceptance(live)
        if _boot_ingress_identity(live) != ingress:
            raise RuntimeError("boot ingress changed before promotion")
        if any(current.get(key) != acceptance.get(key) for key in identity_keys):
            raise RuntimeError("functional acceptance identity changed before promotion")

    import grabowski_mcp as base
    base._append_audit({
        "timestamp_unix": int(now.timestamp()),
        "operation": "native-day2-promotion-admission",
        **({"admission_kind": "approved-native-owner-policy",
            "owner_policy_admission_sha256": _canonical_digest(admission)}
           if automatic_policy else {"connector_id": admission["connector_id"]}),
        "target": "host:heim-pc",
        "boot_id": live["boot_id"], "authority_sha256": digest,
        "functional_acceptance_sha256": _canonical_digest(acceptance),
    })
    result = _dispatch_bound_promotion(
        operator, privileged, repo, receipts, live, build_path, staging_path,
        observation, authority, digest, owner, snapshots, verify_admission,
        verified_binding=binding)
    result["pre_promotion_functional_acceptance"] = acceptance
    return result


def promote(operator: Any, privileged: Any, parameters: dict[str, str] | None,
            *, admit_new_promotion: Callable[[], dict[str, Any]] | None = None,
            automatic_policy: bool = False, expected_boot_id: str | None = None) -> dict[str, Any]:
    # Only the internal scheduled app reconciler selects automatic_policy.
    # No public promotion parameter accepts a policy, principal or target.
    if automatic_policy and (admit_new_promotion is not None
                             or not isinstance(expected_boot_id, str)
                             or not _BOOT_ID.fullmatch(expected_boot_id)):
        raise PermissionError("automatic promotion requires exact internal boot binding")
    promotion_plan(parameters)
    if not parameters or "confirmation" not in parameters:
        raise ValueError("explicit promotion or readback intent required")
    confirmation = parameters["confirmation"]
    operator._require_operator_mutation("power_execute", host="heim-pc")
    if confirmation == _PROMOTE_CONFIRMATION and operator._trusted_owner_mode() is not True:
        raise PermissionError("trusted-owner promotion decision required")
    home = operator.HOME
    repo = home / "repos/heim-pc"
    receipts = home / ".local/state/heim-pc/managed-builds/native-nix/receipts"
    keys = sorted(["host:heim-pc", "path:" + str(receipts.parent)])
    for key in keys:
        operator._require_operator_mutation("resource_lease", host="heim-pc",
                                           path=key[5:] if key.startswith("path:") else None)
    owner = "operator:native-day2-promote-" + uuid.uuid4().hex
    try:
        lease = resources.acquire_resources(owner, keys, purpose="native Day2 promotion", ttl_seconds=4200)
    except resources.ResourceConflict:
        return {"operation": PROMOTE_OPERATION, "status": "resources_busy", "success": False,
                "effect_started": False}
    snapshots = lease.get("leases") if isinstance(lease, dict) else None
    if (not isinstance(snapshots, list) or len(snapshots) != len(keys)
            or any(not isinstance(item, dict) or item.get("owner_id") != owner
                   or item.get("resource_key") not in keys
                   or type(item.get("expires_at_unix")) is not int for item in snapshots)
            or {item["resource_key"] for item in snapshots} != set(keys)):
        observed = resources.inspect_resources(keys)
        _release_stage_leases(owner, [item for key, item in observed.items()
                                     if key in keys and item.get("owner_id") == owner])
        raise RuntimeError("native promotion lease acquisition unconfirmed")
    expected_leases = {item["resource_key"]: item for item in snapshots}

    def require_lease() -> None:
        if (min(item["expires_at_unix"] for item in snapshots) <= datetime.now(timezone.utc).timestamp()
                or resources.inspect_resources(keys) != expected_leases):
            raise PermissionError("native promotion lease changed")

    result = None
    locator_path = None
    reconciling = False
    try:
        require_lease()
        live = _live_boot_identity()
        if automatic_policy and live["boot_id"] != expected_boot_id:
            raise RuntimeError("automatic promotion boot changed before lease")
        locator_path = _promotion_locator_path(receipts, live["boot_id"])
        if os.path.lexists(locator_path):
            # A prior request on the same boot always takes the readback path,
            # even if this caller explicitly asked to promote. No new authority.
            reconciling = True
            result = _reconcile_promotion(operator, privileged, receipts, live, require_lease)
        elif confirmation == _RECONCILE_CONFIRMATION or live["booted"] == live["approved"]:
            result = {"status": "already_approved" if live["booted"] == live["approved"] else "promotion_locator_required",
                      "success": False, "effect_started": False}
        elif admit_new_promotion is None and not automatic_policy:
            # A local/direct invocation and caller intent alone are not the
            # authenticated, purpose-bound primary-operator admission.
            result = {"status": "independent_promotion_authority_required",
                      "success": False, "effect_started": False,
                      "promotion_authorized": False,
                      "reconciliation_required": False}
        else:
            result = _promote_authenticated_testboot(
                operator, privileged, repo, receipts, live, owner, snapshots,
                require_lease, admit_new_promotion, automatic_policy=automatic_policy)
        if result.get("success") is True and result.get("promotion_receipt"):
            try:
                current = _live_boot_identity()
                result["promotion_observation"] = _observe_promoted_state(
                    operator, privileged, repo, result["promotion_receipt"], current, require_lease)
                result["post_promotion_functional_acceptance"] = _functional_promotion_acceptance(current)
                if automatic_policy and result.get("promotion_receipt_persisted") is True:
                    require_lease()
                    _publish_exact(_promotion_observation_path(receipts, current["boot_id"]),
                                   _canonical_bytes({
                                       "execution_receipt_sha256": result["promotion_receipt"]["receipt_sha256"],
                                       "observation": result["promotion_observation"],
                                   }))
                result["promotion_effect_confirmed"] = True
                result["status"] = ("promotion_observed" if result.get("promotion_receipt_persisted") is True
                                    else "promotion_receipt_persistence_required")
                result["success"] = result.get("promotion_receipt_persisted") is True
                result["reconciliation_required"] = not result["success"]
            except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError,
                    subprocess.SubprocessError) as exc:
                result.update(success=False, promotion_effect_confirmed=True,
                              reconciliation_required=True,
                              post_promotion_observation_required=True,
                              post_promotion_error_type=type(exc).__name__)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError,
            subprocess.SubprocessError) as exc:
        if result is None:
            # A retained locator may name a dispatch whose result was lost.
            # Never turn that uncertainty into authority to repeat promotion.
            locator_retained = locator_path is not None and os.path.lexists(locator_path)
            uncertain = reconciling or locator_retained
            result = {"status": "promotion_unconfirmed" if uncertain else "promotion_blocked",
                      "success": False, "effect_started": None if uncertain else False,
                      "reconciliation_required": uncertain,
                      "error_type": type(exc).__name__}
    finally:
        try:
            _release_stage_leases(owner, snapshots)
        except Exception as exc:
            if result is None:
                raise
            result.update(lease_release_verified=False, lease_owner_id=owner,
                          lease_release_error_type=type(exc).__name__)
        else:
            if result is not None:
                result["lease_release_verified"] = True
    return {"operation": PROMOTE_OPERATION, **result,
            "final_activation_receipt_established": False}



APP_RELEASE_OPERATION = "native-nix-app-release"
_APP_PROFILE = Path("/nix/var/nix/profiles/grabowski-operator")
_APP_PACKAGE = re.compile(r"/nix/store/[0-9a-z]{32}-grabowski-operator-[0-9a-f]{8}\Z")


@lru_cache(maxsize=4)
def _app_observe_desired(executable: str, target: str) -> tuple[Path, str]:
    # The executable is the immutable system's fixed recipe observer. Only
    # successful observations of an exact upstream revision are cached; a
    # different system recipe or protected main cannot reuse this result.
    outcome = subprocess.run(
        [executable], cwd="/", env={"PATH": "/run/current-system/sw/bin",
                                      "LANG": "C", "LC_ALL": "C"},
        capture_output=True, timeout=120, check=False,
    )
    if outcome.returncode:
        raise RuntimeError("native desired package observation failed")
    value = _json_bytes(outcome.stdout)
    package, deriver = value.get("package_path"), value.get("deriver")
    if (type(value.get("schema_version")) is not int or value["schema_version"] != 1
            or value.get("kind") != "heim_pc.native_app_desired_package"
            or value.get("operator_revision") != target
            or value.get("activation_authorized") is not False
            or not isinstance(package, str) or not _APP_PACKAGE.fullmatch(package)
            or not package.endswith("-" + target[:8])
            or not isinstance(deriver, str)
            or not re.fullmatch(r"/nix/store/[0-9a-z]{32}-grabowski-operator-"
                                + target[:8] + r"\.drv", deriver)):
        raise RuntimeError("native desired package identity mismatch")
    return Path(package), deriver


def _app_desired_package(live: dict[str, str], target: str) -> tuple[Path, str] | None:
    executable = Path(live["booted"]) / "sw/bin/heim-pc-grabowski-package-observe"
    try:
        resolved = executable.resolve(strict=True)
    except FileNotFoundError:
        # A regular system release must adopt the new observation contract.
        # Source equality is not a substitute, even on an older system.
        return None
    info = resolved.stat()
    if (not resolved.is_relative_to(Path("/nix/store"))
            or not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o022 or not info.st_mode & 0o111):
        raise RuntimeError("native desired package observer is not immutable")
    return _app_observe_desired(str(resolved), target)


def _app_serving_package() -> Path | None:
    # The immutable module actually executing this operation is physical
    # evidence, unlike release_id which can be equal for different recipes.
    module = Path(__file__).resolve(strict=True)
    package = module.parents[3]
    if (not _APP_PACKAGE.fullmatch(str(package))
            or module != package / "lib/python3.12/site-packages/grabowski_native_receipt.py"):
        return None
    return package


def _app_realized_desired_package(live: dict[str, str], desired: Path,
                                  deriver: str, target: str) -> Path | None:
    try:
        info = desired.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("native realized package is not immutable")
    # Day2 or a previous managed build may already have realized this exact
    # output. Reuse it without another producer task or synthetic receipt.
    # Root independently repeats its existing deriver/ultimate/ABI checks.
    outcome = subprocess.run(
        [str(Path(live["booted"]) / "sw/bin/nix"), "--store", "daemon",
         "path-info", "--json", str(desired)],
        cwd="/", env={"PATH": "/run/current-system/sw/bin",
                      "HOME": str(Path.home()), "LANG": "C", "LC_ALL": "C"},
        capture_output=True, timeout=30, check=False,
    )
    if outcome.returncode:
        raise RuntimeError("native realized package observation failed")
    row = _json_bytes(outcome.stdout).get(str(desired))
    if (not isinstance(row, dict) or row.get("deriver") != deriver
            or row.get("ultimate") is not True
            or _app_package_release(desired)["source_revision"] != target):
        raise RuntimeError("native realized package identity mismatch")
    return desired


def _app_retry_reason(parameters: dict[str, str] | None) -> str:
    if parameters in (None, {}, {"automatic": "true"}):
        return ""
    if (not isinstance(parameters, dict) or set(parameters) != {"retry_reason"}
            or not isinstance(parameters["retry_reason"], str)):
        raise ValueError("native app release accepts automatic=true or an explicit retry_reason, never both")
    reason = " ".join(parameters["retry_reason"].split())
    if not reason or len(reason) > 512:
        raise ValueError("native app release retry_reason must explain changed conditions")
    return reason


def app_release_plan(parameters: dict[str, str] | None) -> dict[str, Any]:
    _app_retry_reason(parameters)
    return {
        "name": APP_RELEASE_OPERATION,
        "description": "Converge the native Grabowski application profile to protected main without a system rollout.",
        "parameter_names": ["automatic (optional; true for scheduled convergence; incompatible with retry_reason)",
                            "retry_reason (optional; explicit retry of a known failed task after changed conditions)"],
        "effect": "application_release",
        "steps": ["observe immutable native desired package and actual serving profile",
                  "reuse the exact realized package or existing managed operator build",
                  "converge the existing root-owned release unit through a host-leased task",
                  "verify the live serving release and unchanged boot state"],
        "reboot": False,
        "does_not_establish": ["system rollout", "external platform publication"],
    }


def _protected_app_revision(operator: Any) -> str:
    revision = _command_output(operator.grabowski_github(
        ["api", "repos/heimgewebe/grabowski/branches/main", "--jq", ".commit.sha"]
    )).strip()
    if not _REV.fullmatch(revision):
        raise RuntimeError("protected operator main observation is invalid")
    return revision


def _app_package_release(path: Path) -> dict[str, Any]:
    if not re.fullmatch(r"/nix/store/[0-9a-z]{32}-grabowski-operator-[0-9a-f]{8}", str(path)):
        raise RuntimeError("native application package identity invalid")
    release = _json_bytes(_read(path / "share/grabowski/nixos-release.json"))
    revision = release.get("source_revision")
    if (type(release.get("schema_version")) is not int or release["schema_version"] != 1
            or not isinstance(revision, str) or not _REV.fullmatch(revision)
            or not path.name.endswith("-" + revision[:8])
            or not isinstance(release.get("release_id"), str)
            or not release["release_id"].startswith(revision[:8] + "-nixos-lock")
            or release.get("entrypoint") != "bin/grabowski-operator"):
        raise RuntimeError("native application package release mismatch")
    return release


def _app_build_plan(repo: Path, revision: str, target: str,
                    desired: Path) -> tuple[list[str], dict[str, Any]]:
    argv = ["python3", "-B", "scripts/managed_build.py", "native-nix",
            "--repo", str(repo), "--revision", revision, "--ref", "refs/heads/main", "--operator",
            "--expected-operator-package", str(desired)]
    outcome = subprocess.run([*argv, "--dry-run"], cwd=repo, env=_subprocess_environment(repo),
                             capture_output=True, timeout=60, check=False)
    if outcome.returncode not in (0, 3):
        raise RuntimeError("native operator build planning failed")
    plan = _json_bytes(outcome.stdout)
    state = repo.parent.parent / ".local/state/heim-pc/managed-builds/native-nix"
    identity = plan.get("identity_sha256")
    if (plan.get("kind") != "heim_pc.native_nix_build_plan"
            or plan.get("source_revision") != revision or plan.get("source_ref") != "refs/heads/main"
            or plan.get("repository_root") != str(repo) or plan.get("target") != "grabowski-operator-pinned"
            or plan.get("operator_revision") != target
            or plan.get("expected_operator_package") != str(desired)
            or not isinstance(identity, str) or not _SHA.fullmatch(identity)
            or plan.get("state_root") != str(state)
            or plan.get("receipt") != str(state / "receipts" / (identity + ".json"))
            or plan.get("out_link") != str(state / "roots" / identity)
            or plan.get("active_fence") != str(state / "active.json")
            or not isinstance(plan.get("blocked"), bool)
            or (outcome.returncode == 3) != plan["blocked"]):
        raise RuntimeError("native operator build plan drifted")
    return argv, plan


def _app_build_package(plan: dict[str, Any]) -> Path | None:
    """Reuse the producer's exact receipt and realized root; the root release
    implementation still independently selects and validates its Nix candidate.
    A local receipt does not authorize activation.
    """
    path = Path(plan["receipt"])
    try:
        receipt = _json_bytes(_read(path))
    except FileNotFoundError:
        return None
    bound = ("identity_sha256", "source_revision", "source_ref", "source_authority",
             "lock_sha256", "nix_executable", "policy_sha256", "target",
             "operator_revision", "operator_release_id", "operator_lock_sha256")
    closure = receipt.get("closure")
    if (type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 2
            or receipt.get("kind") != "heim_pc.native_nix_operator_build_receipt"
            or receipt.get("status") != "success" or receipt.get("activation_authorized") is not False
            or any(key not in plan or receipt.get(key) != plan[key] for key in bound)
            or not isinstance(closure, dict) or closure.get("gc_root") != plan["out_link"]):
        raise RuntimeError("native operator build receipt mismatch")
    package = Path(plan["out_link"]).resolve(strict=True)
    release = _app_package_release(package)
    if (closure.get("package_path") != str(package) or closure.get("release") != release
            or ("expected_operator_package" in plan
                and str(package) != plan["expected_operator_package"])
            or release["source_revision"] != plan["operator_revision"]
            or release["release_id"] != plan["operator_release_id"]
            or release.get("runtime_lock_sha256") != plan["operator_lock_sha256"]):
        raise RuntimeError("native operator build package mismatch")
    return package


_BOOT_RETRY = "one native package rebuild after verified system shutdown"


def _build_shutdown(task: dict[str, Any]) -> str | None:
    """Require the exact invocation inside the previous boot's manager teardown."""
    unit = f"grabowski-task-{task['task_id']}-a1.service"
    proof = (task.get("last_observation") or {}).get("exit_evidence") or {}
    invocation = proof.get("invocation_id")
    if (task.get("attempt") != 1 or task.get("host") != "heim-pc"
            or task.get("authoritative_unit") != unit or task.get("systemd_scope") != "user"
            or proof.get("source") != "systemd-journal-terminal-v1" or proof.get("unit") != unit
            or not task.get("argv_sha256") or proof.get("argv_sha256") != task["argv_sha256"]
            or not isinstance(invocation, str) or not re.fullmatch("[0-9a-f]{32}", invocation)
            or (proof.get("service_result"), proof.get("exit_code"), proof.get("exit_status"))
            != ("success", "killed", "TERM")):
        return None
    uid = os.getuid()
    manager = f"user@{uid}.service"
    # No free-form logs, wall-clock proximity, or guessed task IDs. Require
    # both managers, completed stop jobs and the system shutdown transaction.
    try:
        log = subprocess.run([
            "/run/current-system/sw/bin/journalctl", "--boot=-1", "--no-pager", "-n", "32",
            "-o", "json", "--output-fields=_PID,UNIT,USER_UNIT,USER_INVOCATION_ID,JOB_ID,JOB_TYPE,JOB_RESULT",
            "_PID=1", "UNIT=" + manager, "UNIT=reboot.target", "UNIT=poweroff.target",
            "+", "_COMM=systemd", f"_UID={uid}", "_SYSTEMD_UNIT=" + manager,
            "_SYSTEMD_USER_UNIT=init.scope", "USER_UNIT=" + unit, "USER_UNIT=shutdown.target",
        ], capture_output=True, check=True, timeout=8)
        rows = [json.loads(line) for line in log.stdout.splitlines()]
        jobs = [row for row in rows if row.get("JOB_TYPE")
                and not (row.get("UNIT") == manager and row["JOB_TYPE"] == "start")]
        if len(rows) >= 32 or len(jobs) != 8:
            return None
        begin, running, down, stopping, stopped, shutdown, gone, end = jobs
        boot = begin["_BOOT_ID"]
        if (not re.fullmatch("[0-9a-f]{32}", boot)
                or any(row["_BOOT_ID"] != boot for row in jobs)
                or any(int(a["__MONOTONIC_TIMESTAMP"]) >= int(b["__MONOTONIC_TIMESTAMP"])
                       for a, b in zip(jobs, jobs[1:]))):
            return None
        if any(row["_PID"] != "1" for row in (down, gone, end)):
            return None
        if any(row["_PID"] != begin["_PID"] or row["USER_UNIT"] != unit
               or row["USER_INVOCATION_ID"] != invocation for row in (begin, running, stopping, stopped)):
            return None
        if (shutdown["_PID"] != begin["_PID"] or shutdown["USER_UNIT"] != "shutdown.target"
                or down["UNIT"] != manager or gone["UNIT"] != manager
                or end["UNIT"] not in ("reboot.target", "poweroff.target")):
            return None
        for first, last, action in ((begin, running, "start"), (down, gone, "stop"),
                                    (stopping, stopped, "stop")):
            if (not first["JOB_ID"] or first["JOB_ID"] != last["JOB_ID"]
                    or first["JOB_TYPE"] != action or last["JOB_TYPE"] != action
                    or "JOB_RESULT" in first or last["JOB_RESULT"] != "done"):
                return None
        if any(row["JOB_TYPE"] != "start" or row["JOB_RESULT"] != "done" for row in (shutdown, end)):
            return None
        # Both shutdown jobs must already have been allocated before their
        # corresponding stop jobs. Reject a stop queued before teardown.
        if not (int(begin["JOB_ID"]) < int(shutdown["JOB_ID"]) < int(stopping["JOB_ID"])
                and int(end["JOB_ID"]) < int(down["JOB_ID"])):
            return None
        return boot
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        return None


def _app_task(operator: Any, *, argv: list[str], cwd: Path, keys: list[str],
              revision: str, fingerprint: str, purpose: str,
              runtime_seconds: int, start_allowed: bool = True,
              retry_reason: str = "",
              recovery_ready: Callable[[], bool] | None = None) -> dict[str, Any] | None:
    # Keep one existing Task identity per exact phase. Do not rely on the
    # generic short successful-reuse window for a lost release response.
    # An explicit retry uses the Task owner's existing predecessor-bound
    # contract; an unknown effect is never automatically repeated.
    identity = {"repository_head": revision, "source_fingerprint_sha256": fingerprint,
                "purpose": purpose, "scope_sha256": _canonical_digest(keys)}
    normalized = tasks._normalize_task_operation_identity(identity, cwd=str(cwd))
    prior = tasks._latest_task_for_operation_identity(normalized["operation_identity_sha256"])
    retry = {}
    if prior is not None:
        observed = tasks.grabowski_task_status(str(prior["task_id"]))
        if not start_allowed or not retry_reason or prior.get("resume_policy") != "manual":
            return observed
        launcher = json.loads(prior.get("launcher_json") or "{}")
        previous_retry = launcher.get("operation_retry_binding") or {}
        if observed["state"] == "signalled" and recovery_ready is not None:
            if (purpose != "native operator package build" or previous_retry
                    or launcher.get("retry_binding") or launcher.get("operation_identity") != normalized
                    or observed.get("task_id") != prior["task_id"] or observed.get("argv") != argv
                    or observed.get("cwd") != str(cwd) or observed.get("resource_keys") != keys
                    or observed.get("runtime_seconds") != runtime_seconds
                    or not _build_shutdown(observed) or not recovery_ready()):
                return observed
            retry_reason = _BOOT_RETRY
        elif (observed["state"] != "failed" or previous_retry.get("force_new_reason") == retry_reason
              or (recovery_ready is not None and previous_retry.get("force_new_reason") == _BOOT_RETRY)):
            return observed
        # Task owner verifies terminal receipt, lease release and latest
        # predecessor under the mutation lock, including stale concurrent retries.
        retry = {"supersedes_task_id": observed["task_id"], "force_new_reason": retry_reason}
    if not start_allowed:
        return None
    operator._require_operator_mutation("terminal_execute", path=str(cwd), host="heim-pc")
    for key in keys:
        operator._require_operator_mutation("resource_lease", host="heim-pc",
                                           path=key[5:] if key.startswith("path:") else None)
    # The task owner performs atomic identity deduplication and resource
    # admission. No local alternate process or release ledger.
    result = tasks.grabowski_task_start(
        host="heim-pc", argv=argv, cwd=str(cwd), runtime_seconds=runtime_seconds,
        resource_keys=keys, resume_policy="manual", operation_identity=identity,
        chronik_outbox=True, chronik_operation="deploy", chronik_component="grabowski",
        _native_app_release=purpose == "native operator application release",
        **retry)
    return result["task"]


def _app_rollback_hold() -> dict[str, Any] | None:
    # Observe Nix's own generation selection. Root's automatic executor
    # independently enforces the hold under its existing activation lock.
    # Only an explicit resume uses the changed native link identity for task
    # deduplication; ordinary release task identity remains unchanged.
    info = _APP_PROFILE.lstat()
    selected = os.readlink(_APP_PROFILE)
    match = re.fullmatch(r"grabowski-operator-([0-9]+)-link", selected)
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or match is None:
        raise RuntimeError("native application generation selection invalid")
    number = int(match.group(1))
    forward = sorted(
        int(m.group(1)) for path in _APP_PROFILE.parent.iterdir()
        if (m := re.fullmatch(r"grabowski-operator-([0-9]+)-link", path.name))
        and int(m.group(1)) > number
    )
    after = _APP_PROFILE.lstat()
    if (info.st_ino, info.st_dev, info.st_mtime_ns) != (
        after.st_ino, after.st_dev, after.st_mtime_ns
    ) or os.readlink(_APP_PROFILE) != selected:
        raise RuntimeError("native application generation selection changed")
    if not forward:
        return None
    return {"selected": number, "forward": forward, "device": info.st_dev,
            "inode": info.st_ino, "mtime_ns": info.st_mtime_ns}


def _app_release_manager(live: dict[str, str], *, automatic: bool = False) -> dict[str, str]:
    unit = "grabowski-operator-release@update-auto.service" if automatic else "grabowski-operator-release@update.service"
    command = [str(Path(live["booted"]) / "sw/bin/systemctl"), "show",
               unit, "--no-pager",
               "--property=LoadState,ActiveState,SubState,Result"]
    outcome = subprocess.run(command, cwd="/", capture_output=True, timeout=15, check=False)
    if outcome.returncode != 0:
        raise RuntimeError("native release manager observation failed")
    fields = dict(line.split("=", 1) for line in outcome.stdout.decode("utf-8").splitlines())
    if (set(fields) != {"LoadState", "ActiveState", "SubState", "Result"}
            or fields["LoadState"] != "loaded"):
        raise RuntimeError("native release unit is not available")
    return fields


def _app_staged_release_supported(live: dict[str, str]) -> bool:
    # Do not build for a known incompatible old root executor. CLI capability
    # discovery is not boot admission; the root unit owns exact native boot proof.
    executable = Path(live["booted"]) / "sw/bin/heim-pc-nixos-activation-executor"
    try:
        outcome = subprocess.run([str(executable), "--help"], cwd="/",
                                 capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("native staged application release capability unconfirmed") from exc
    if outcome.returncode != 0 or len(outcome.stdout) > 65536:
        raise RuntimeError("native staged application release capability unconfirmed")
    return (re.search(rb"\bobserve-application-release\b", outcome.stdout) is not None
            and (live["booted"] == live["approved"]
                 or re.search(rb"\bnative-testboot\b", outcome.stdout) is not None))


def _app_system_package(system: str) -> Path | None:
    """Identify the immutable system default, never a generated override."""
    unit = (Path(system) / "etc/systemd/system/grabowski-operator.service").resolve(strict=True)
    if not unit.is_relative_to("/nix/store"):
        return None
    starts = [line for line in _read(unit).decode().splitlines() if line.startswith("ExecStart=")]
    if len(starts) != 1:
        return None
    match = re.fullmatch(r"ExecStart=(/nix/store/[0-9a-z]{32}-grabowski-operator-[0-9a-f]{8})"
                         r"/bin/grabowski-operator", starts[0])
    return Path(match[1]) if match else None


def _app_abi_fallback(live: dict[str, str], serving: Path | None,
                      previous: dict[str, Any]) -> dict[str, Any] | None:
    # After an ABI change the generator can legitimately ignore an incompatible
    # profile. Only the root release unit may seed it from the serving default.
    if (serving is None or live["booted"] == live["recovery"]
            or not live["current"] == live["booted"] == live["approved"] == live["profile"]):
        return None
    try:
        if serving != _app_system_package(live["booted"]):
            return None
        release = _app_package_release(serving)
    except (OSError, RuntimeError, ValueError):
        return None
    locks = [item.get("runtime_lock_sha256") for item in (previous, release)]
    if not all(isinstance(lock, str) and _SHA.fullmatch(lock) for lock in locks) or locks[0] == locks[1]:
        return None
    return release


def _app_next_boot_contract_conflict(live: dict[str, str], candidate: Path) -> bool:
    """Skip a futile automatic start only for a known exact-contract mismatch.

    Mirror the negative case of require_next_boot_compatibility. Missing or
    unfamiliar evidence leaves the decision to the immutable root unit.
    """
    current = live["current"]
    other = live["profile"] if live["profile"] != current else live["approved"]
    if current == other:
        return False
    try:
        generator = "etc/systemd/system-generators/grabowski-native-release"
        paths = [(Path(system) / generator).resolve(strict=True) for system in (current, other)]
        if paths[0] == paths[1] or not all(re.fullmatch(
                r"/nix/store/[0-9a-z]{32}-grabowski-native-release-generator", str(p)) for p in paths):
            return False
        default = _app_system_package(other)
        if default is None:
            return False
        contract = "share/grabowski/config/runtime-entrypoint.json"
        files = [base / contract for base in (candidate, default)]
        if any(path.resolve(strict=True) != path for path in files):
            return False
        return _read(files[0]) != _read(files[1])
    except (OSError, RuntimeError, ValueError):
        return False


def _automatic_retry_reason(now: datetime | None = None) -> str:
    """Hourly retry window for a failed phase in scheduled convergence.

    Without it, one failed build or release task with an unchanged identity
    (same package, system and previous profile) was returned on every tick
    and blocked convergence until the next reboot. The Task owner only
    reuses a reason once and only supersedes a known *failed* task, never an
    unknown effect; a deliberate rollback stays held (rollback_held).
    """
    hour = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%HZ")
    return f"automatic hourly retry of a failed native release phase ({hour})"


def app_release(operator: Any, parameters: dict[str, str] | None,
                *, privileged: Any = None) -> dict[str, Any]:
    retry_reason = _app_retry_reason(parameters)
    automatic = parameters == {"automatic": "true"}
    if automatic:
        retry_reason = _automatic_retry_reason()
    operator._require_operator_mutation("power_execute", host="heim-pc")
    if operator._trusted_owner_mode() is not True:
        raise PermissionError("native application update requires trusted owner")
    target = _protected_app_revision(operator)
    live = _live_boot_identity()
    def result(status: str, **fields: Any) -> dict[str, Any]:
        return {"operation": APP_RELEASE_OPERATION, "status": status, "operator_revision": target,
                "success": status == "already_current", "reboot_requested": False,
                "system_activation_requested": False, **fields}
    # Reconciled native testboots do not require persistent promotion.
    # Reject only obvious identity drift or a recovery-only boot here.
    if (live["current"] != live["booted"]
            or (live["booted"] != live["approved"]
                and (live["profile"] != live["booted"] or live["booted"] == live["recovery"]))):
        return result("release_reconciliation_required", effect_started=False)
    if automatic:
        postboot = _automatic_postboot_promotion(operator, privileged, live)
        if postboot is not None:
            return result(postboot["status"], **{k: v for k, v in postboot.items() if k != "status"})
    manager = _app_release_manager(live, automatic=automatic)
    if manager["ActiveState"] in ("activating", "active", "deactivating", "reloading"):
        return result("release_pending", manager=manager)
    if manager["ActiveState"] not in ("inactive", "failed"):
        return result("release_reconciliation_required", manager=manager)
    profile = _APP_PROFILE.resolve(strict=True)
    hold = _app_rollback_hold()
    if automatic and hold is not None:
        return result("rollback_held", effect_started=False)
    release = _app_package_release(profile)
    acceptance = _functional_promotion_acceptance(live)
    serving = _app_serving_package()
    if serving != profile:
        fallback = _app_abi_fallback(live, serving, release) if automatic and hold is None else None
        if fallback is None:
            return result("native_profile_runtime_mismatch")
        release = fallback
    if (acceptance["repo_head"] != release["source_revision"]
            or acceptance["release_id"] != release["release_id"]):
        return result("native_profile_runtime_mismatch")
    try:
        observation = _app_desired_package(live, target)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return result("release_reconciliation_required", effect_started=False,
                      reason_code="desired_package_observation_required")
    if observation is None:
        return result("staged_system_executor_required", effect_started=False,
                      reason_code="native_package_observer_required")
    desired, deriver = observation
    if serving != profile and desired in (profile, serving):
        # The unit short-circuits on a serving candidate, leaving the stale
        # selection untouched. Neither path proves a converged profile.
        return result("native_profile_runtime_mismatch")
    if desired == profile:
        if release["source_revision"] != target:
            return result("native_profile_runtime_mismatch")
        if manager["ActiveState"] != "inactive" or manager["Result"] != "success":
            return result("release_reconciliation_required", manager=manager)
        if (_protected_app_revision(operator) != target or _live_boot_identity() != live
                or _APP_PROFILE.resolve(strict=True) != profile or _app_rollback_hold() != hold
                or _app_release_manager(live, automatic=automatic) != manager):
            return result("release_target_changed")
        return result("already_current", release_id=release["release_id"], package_path=str(profile),
                      functional_acceptance=acceptance, effect_started=False)
    # Both pending OneShot and consumed native testboot are handled by the
    # existing root unit. Retain full boot identity and let that unit prove
    # EFI selection, staging receipt and both ABIs under the native lock.
    if live["profile"] != live["approved"] and not _app_staged_release_supported(live):
        return result("staged_system_executor_required", effect_started=False)
    home = operator.HOME
    repo = home / "repos/heim-pc"
    revision = _protected_revision(operator)
    operator._require_operator_mutation("terminal_execute", path=str(repo), repo=str(repo), host="heim-pc")
    try:
        fence = home / ".local/state/heim-pc/managed-builds/native-nix/active.json"
        # A live managed build retains its existing task/readback contract.
        # Do not adopt a newly visible output until its fence has cleared.
        package = None
        if not os.path.lexists(fence):
            try:
                package = _app_realized_desired_package(live, desired, deriver, target)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                return result("build_reconciliation_required", effect_started=False,
                              reason_code="desired_package_realization_unverified")
        if package is None:
            if not _checkout_matches(operator, repo, revision):
                # Existing protected-sync and native task ownership remain
                # the only repository/build mutation paths.
                sync = _sync_checkout(repo, revision)
                if sync.get("status") != "passed":
                    return result("checkout_sync_required", sync=sync)
                _assert_source(operator, repo, revision)
            argv, plan = _app_build_plan(repo, revision, target, desired)
            package = _app_build_package(plan)
            if package is None:
                def recovery_ready() -> bool:
                    # Revalidate after the journal read. Never retry activation,
                    # rollback, an already realized output or a changed plan.
                    if (_protected_app_revision(operator) != target or _protected_revision(operator) != revision
                            or _live_boot_identity() != live or _APP_PROFILE.resolve(strict=True) != profile
                            or _app_rollback_hold() is not None or _app_release_manager(live, automatic=True) != manager
                            or not _checkout_matches(operator, repo, revision)):
                        return False
                    command, fresh = _app_build_plan(repo, revision, target, desired)
                    return (command == argv and fresh["identity_sha256"] == plan["identity_sha256"]
                            and not fresh["blocked"] and _app_build_package(fresh) is None
                            and _app_realized_desired_package(live, desired, deriver, target) is None
                            and not os.path.lexists(fence))

                build = _app_task(operator, argv=argv, cwd=repo,
                                  keys=sorted(["path:" + str(repo), "path:" + plan["state_root"]]),
                                  revision=revision, fingerprint=plan["identity_sha256"],
                                  purpose="native operator package build", runtime_seconds=5700,
                                  start_allowed=not plan["blocked"] and not os.path.lexists(plan["active_fence"]),
                                  retry_reason=retry_reason,
                                  recovery_ready=recovery_ready if automatic else None)
                if build is None:
                    return result("build_budget_blocked" if plan["blocked"] else "build_reconciliation_required")
                if build["state"] in _ACTIVE:
                    return result("build_pending", task_id=build["task_id"])
                if build["state"] != "completed":
                    return result("build_reconciliation_required", task_id=build["task_id"], task_state=build["state"])
                package = _app_build_package(plan)
                if package is None:
                    return result("build_receipt_required", task_id=build["task_id"])
        if package != desired:
            return result("build_reconciliation_required", effect_started=False,
                          reason_code="desired_package_realization_unverified")
        if (serving != profile
                and _app_package_release(package).get("runtime_lock_sha256") != release["runtime_lock_sha256"]):
            return result("native_profile_runtime_mismatch")
        if os.path.lexists(fence):
            return result("build_reconciliation_required")
        # Exact upstream target and observed boot state must still match. The
        # root-owned unit independently resolves protected main and refuses an
        # unrealized/invalid derivation, or rolls back failed release health.
        if (_protected_app_revision(operator) != target or _protected_revision(operator) != revision
                or _live_boot_identity() != live or _APP_PROFILE.resolve(strict=True) != profile
                or _app_rollback_hold() != hold or _app_release_manager(live, automatic=automatic) != manager):
            return result("release_target_changed")
        if automatic and _app_next_boot_contract_conflict(live, package):
            return result("staged_system_executor_required", effect_started=False,
                          reason_code="next_boot_contract_mismatch",
                          next_action="Reconcile boot and promotion before automatic release.")
        operator._require_operator_mutation("power_execute", host="heim-pc")
        unit = "grabowski-operator-release@update-auto.service" if automatic else "grabowski-operator-release@update.service"
        command = ["sudo", "-n", "/run/current-system/sw/bin/systemctl", "start", unit]
        identity = {"package": str(package), "system": live["booted"], "previous": str(profile)}
        if hold is not None:
            # The same package pair may have been successfully activated in
            # the past, before a deliberate rollback. Bind the new explicit
            # resume to the actual changed Nix selection, not that old task.
            identity["rollback_selection"] = hold
        release_task = _app_task(operator, argv=command, cwd=home, keys=["host:heim-pc"],
                                revision=target, fingerprint=_canonical_digest(identity),
                                purpose="native operator application release", runtime_seconds=600,
                                retry_reason=retry_reason)
        if release_task["state"] in _ACTIVE:
            return result("release_pending", task_id=release_task["task_id"], package_path=str(package))
        # A previous serving process cannot attest its own successor. Never
        # turn a successful exit into a release proof or launch another unit.
        return result("release_observation_required" if release_task["state"] == "completed"
                      else "release_reconciliation_required", task_id=release_task["task_id"],
                      task_state=release_task["state"], package_path=str(package))
    except resources.ResourceConflict:
        return result("resources_busy")


def observe(operator: Any, privileged: Any, parameters: dict[str, str] | None) -> dict[str, Any]:
    observe_plan(parameters)
    verify_promotion = parameters == {"promotion_evidence": "verify"}
    # This operation launches only the existing root observer via the same
    # authorized broker. It has no authority to alter profiles or EFI defaults.
    operator._require_operator_mutation("power_execute", host="heim-pc")
    home = operator.HOME
    receipts = home / ".local/state/heim-pc/managed-builds/native-nix/receipts"
    keys = ["host:heim-pc", "path:" + str(receipts.parent)]
    for key in keys:
        operator._require_operator_mutation("resource_lease", host="heim-pc",
                                           path=key[5:] if key.startswith("path:") else None)
    owner = "operator:native-day2-observe-" + uuid.uuid4().hex

    def result(status: str, **fields: Any) -> dict[str, Any]:
        return {"operation": OBSERVE_OPERATION, "status": status,
                "success": status == "boot_observed", "promotion_authorized": False,
                "effect_started": False, "does_not_establish": [
                    "application_health", "persistent_promotion_authority", "production_rollout"],
                **fields}

    try:
        lease = resources.acquire_resources(owner, keys, purpose="native Day2 post-boot observation",
                                             ttl_seconds=360 if verify_promotion else 180)
    except resources.ResourceConflict:
        return result("resources_busy")
    snapshots = lease.get("leases") if isinstance(lease, dict) else None
    if (not isinstance(snapshots, list) or len(snapshots) != len(keys)
            or any(not isinstance(item, dict) or item.get("owner_id") != owner
                   for item in snapshots)
            or {item.get("resource_key") for item in snapshots} != set(keys)):
        observed = resources.inspect_resources(keys)
        _release_stage_leases(owner, [item for key, item in observed.items()
                                     if key in keys and item.get("owner_id") == owner])
        raise RuntimeError("native post-boot lease acquisition unconfirmed")
    outcome = None
    try:
        live = _live_boot_identity()
        if live["current"] != live["booted"] or live["profile"] != live["booted"]:
            outcome = result("boot_identity_reconciliation_required")
        elif live["booted"] == live["approved"]:
            outcome = result("already_approved", system_closure=live["booted"])
        else:
            selected = _staged_boot_receipt(receipts, live)
            if selected is None:
                outcome = result("staging_receipt_required", system_closure=live["booted"])
            else:
                path, raw, staging = selected
                def require_lease() -> None:
                    if resources.inspect_resources(keys) != {
                            item["resource_key"]: item for item in snapshots}:
                        raise RuntimeError("native post-boot lease changed")
                observation = _observe_staged_boot_under_lease(
                    operator, privileged, home / "repos/heim-pc", live, path,
                    raw, staging, require_lease)
                binding = (_verified_promotion_build_binding(home / "repos/heim-pc", receipts, live, staging)
                           if verify_promotion else _promotion_build_binding(receipts, staging))
                if (_live_boot_identity() != live or _read(path) != raw
                        or resources.inspect_resources(keys) != {
                            item["resource_key"]: item for item in snapshots}):
                    raise RuntimeError("native post-boot evidence changed during verification")
                outcome = result("boot_observed", system_closure=live["booted"],
                                 source_revision=staging["source_revision"],
                                 observation=observation, promotion_build=binding)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError,
            subprocess.SubprocessError) as exc:
        # The observer never mutates boot state. Unknown readback is not a
        # successful observation, nor a reason to run a different root command.
        outcome = result("observation_unconfirmed", error_type=type(exc).__name__)
    finally:
        try:
            _release_stage_leases(owner, snapshots)
        except Exception as exc:
            if outcome is None:
                raise
            outcome.update(lease_release_verified=False, lease_owner_id=owner,
                           lease_release_error_type=type(exc).__name__)
        else:
            if outcome is not None:
                outcome["lease_release_verified"] = True
    return outcome
