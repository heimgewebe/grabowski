from __future__ import annotations

from contextlib import closing, nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any
import uuid

import grabowski_checkouts as checkouts
import grabowski_checkout_terminal_sources as sources


SCHEMA_VERSION = checkouts.TERMINAL_RECONCILIATION_SCHEMA_VERSION
PREVIEW_TTL_SECONDS = checkouts.TERMINAL_RECONCILIATION_PREVIEW_TTL_SECONDS
CONFIRMATION = checkouts.TERMINAL_RECONCILIATION_CONFIRMATION
_ALLOWED_SOURCE_PHASES = frozenset({"active", "completed_retained"})
_REVIEW_EVIDENCE_DIR = ".review-audits"
_REVIEW_EVIDENCE_MAX_FILES = 64
_REVIEW_EVIDENCE_MAX_FILE_BYTES = 2 * 1024 * 1024
_REVIEW_EVIDENCE_MAX_TOTAL_BYTES = 8 * 1024 * 1024


def _checkout_key(value: str) -> str:
    if not isinstance(value, str) or checkouts.SHA256_RE.fullmatch(value) is None:
        raise ValueError("checkout_key must be a lowercase SHA-256")
    return value


def _record(checkout_key: str) -> dict[str, Any] | None:
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is None:
        return None
    try:
        row = connection.execute(
            "SELECT * FROM terminal_reconciliations WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
    except sqlite3.OperationalError:
        return None
    finally:
        connection.close()
    if row is None:
        return None
    result = dict(row)
    try:
        receipt = json.loads(result["receipt_json"])
        source_evidence = json.loads(result["source_evidence_json"])
    except json.JSONDecodeError as exc:
        raise RuntimeError("terminal reconciliation record contains invalid JSON") from exc
    if not isinstance(receipt, dict) or not isinstance(source_evidence, dict):
        raise RuntimeError("terminal reconciliation record shape is invalid")
    receipt_core = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    if (
        receipt.get("receipt_sha256") != result["receipt_sha256"]
        or result["receipt_sha256"] != checkouts._sha256_json(receipt_core)
        or source_evidence.get("evidence_sha256") != result["source_evidence_sha256"]
    ):
        raise RuntimeError("terminal reconciliation record digest is invalid")
    _verify_review_snapshot(receipt)
    return {**result, "receipt": receipt, "source_evidence": source_evidence}


def _reconciliation_mode(receipt: dict[str, Any]) -> str | None:
    mode = receipt.get("reconciliation_mode")
    if mode in {"missing_external", "present_retained"}:
        return str(mode)
    binding_after = receipt.get("binding_after")
    if (
        mode is None
        and isinstance(binding_after, dict)
        and binding_after.get("phase") == "externally_terminal_missing"
    ):
        return "missing_external"
    return None


def _legacy_missing_retention_intent(binding: dict[str, Any]) -> dict[str, Any] | None:
    """Recover only a witnessed interrupted, exact no-change review reservation.

    A missing row is not terminal evidence. Preserve the original owner and
    expired deadline; the caller must independently verify source terminality
    and the present, clean, exact remote-secured checkout before committing.
    """
    source = binding.get("source")
    owner = binding.get("owner_id")
    until = binding.get("retention_until_unix")
    if (
        binding.get("phase") != "active"
        or not isinstance(source, dict)
        or source.get("kind") != "thread_focus"
        or not isinstance(owner, str)
        or re.fullmatch(r"lane:[0-9a-f]{32}", owner) is None
        or type(until) is not int
        or type(binding.get("created_at_unix")) is not int
        or not 0 < binding["created_at_unix"] < until <= checkouts._now()
    ):
        return None

    import grabowski_work_acquire as work_acquire

    lane_id = owner.removeprefix("lane:")
    record = work_acquire._read_state(work_acquire._state_root() / f"{lane_id}.json")
    if not isinstance(record, dict) or record.get("lane_id") != lane_id:
        return None
    inputs = record.get("inputs")
    if (
        record.get("state") != "outcome_unknown"
        or record.get("error_class") != "ResourceSchemaInventoryChanged"
        or record.get("compensation") is not None
        or record.get("lifecycle_source") != source
        or not isinstance(inputs, dict)
        or record.get("inputs_sha256") != work_acquire._sha(inputs)
    ):
        return None
    expected = {
        "lane_id": lane_id,
        "lease_owner_id": owner,
        "repo": binding["repo_path"],
        "target_path": binding["checkout_path"],
        "base_head": binding["expected_head"],
        "branch": binding["expected_branch"],
        "source": source,
        "purpose": binding["purpose"],
        "artifact_class": binding["artifact_class"],
        "retention_until_unix": until,
    }
    if any(inputs.get(field) != value for field, value in expected.items()):
        return None
    terminal = record.get("terminal_closeout")
    if (
        not isinstance(terminal, dict)
        or terminal.get("closeout_state") != "no_change_proven"
        or not isinstance(terminal.get("assessment_sha256"), str)
        or checkouts.SHA256_RE.fullmatch(terminal["assessment_sha256"]) is None
    ):
        return None
    return {
        "kind": "interrupted_exact_review_retention",
        "lane_id": lane_id,
        "lane_receipt_sha256": record["receipt_sha256"],
        "assessment_sha256": terminal["assessment_sha256"],
    }


def _snapshot(checkout_key: str) -> dict[str, Any]:
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is None:
        raise RuntimeError("checkout lifecycle database is unavailable")
    try:
        binding_row = connection.execute(
            "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
        retention_row = connection.execute(
            "SELECT * FROM retention WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()
        archive_count = connection.execute(
            "SELECT count(*) FROM archives WHERE checkout_key=?",
            (checkout_key,),
        ).fetchone()[0]
    finally:
        connection.close()
    if binding_row is None:
        raise RuntimeError("checkout lifecycle binding is missing")
    binding = checkouts._lifecycle_public(binding_row)
    if retention_row is None:
        recovery = _legacy_missing_retention_intent(binding)
        if recovery is None:
            raise RuntimeError("checkout retention binding is missing")
        if (
            not isinstance(binding.get("expected_head"), str)
            or checkouts.GIT_OBJECT_RE.fullmatch(binding["expected_head"]) is None
            or not isinstance(binding.get("expected_branch"), str)
        ):
            raise RuntimeError("legacy retention recovery requires exact stored head and branch")
        return {
            "binding": binding,
            "binding_sha256": checkouts._sha256_json(binding),
            "retention": None,
            "retention_sha256": checkouts._sha256_json(None),
            "archive_count": int(archive_count),
            "identity_catchup": None,
            "legacy_retention_recovery": recovery,
        }
    retention = checkouts._retention_public(retention_row)
    identity_fields = (
        "checkout_key",
        "repo_common_dir",
        "repo_path",
        "checkout_path",
        "owner_id",
        "expected_branch",
    )
    mismatched = [field for field in identity_fields if binding.get(field) != retention.get(field)]
    if mismatched:
        raise RuntimeError(
            "checkout binding and retention identity differ: " + ",".join(mismatched)
        )
    for row_name, row in (("binding", binding), ("retention", retention)):
        if (
            not isinstance(row.get("expected_head"), str)
            or checkouts.GIT_OBJECT_RE.fullmatch(row["expected_head"]) is None
            or not isinstance(row.get("expected_branch"), str)
        ):
            raise RuntimeError(
                f"terminal reconciliation requires exact stored {row_name} head and branch"
            )
    identity_catchup: dict[str, Any] | None = None
    if binding["expected_head"] != retention["expected_head"]:
        source = binding.get("source")
        if not (
            binding.get("phase") == "active"
            and isinstance(source, dict)
            and source.get("kind") == "thread_focus"
        ):
            raise RuntimeError(
                "checkout binding and retention identity differ: expected_head"
            )
        identity_catchup = {
            "kind": "thread_focus_retention_head_catchup",
            "binding_expected_head": binding["expected_head"],
            "retention_expected_head": retention["expected_head"],
        }
    return {
        "binding": binding,
        "binding_sha256": checkouts._sha256_json(binding),
        "retention": retention,
        "retention_sha256": checkouts._sha256_json(retention),
        "archive_count": int(archive_count),
        "identity_catchup": identity_catchup,
    }


def _lexical_checkout_path_observation(
    raw_path: str,
) -> tuple[Path, bool, list[str]]:
    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        raise RuntimeError("checkout binding path is not absolute")
    current = Path(path.anchor)
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        current = current / part
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            return path, False, []
        except OSError:
            return path, True, ["checkout-path-unobservable"]
        if stat.S_ISLNK(metadata.st_mode):
            return path, True, ["checkout-path-symlink"]
        if index < len(parts) - 1 and not stat.S_ISDIR(metadata.st_mode):
            return path, True, ["checkout-path-parent-not-directory"]
    return path, True, []


def _branch_head_relation(
    repo: Path, expected_head: str, branch_head: str | None
) -> tuple[str, list[str]]:
    if branch_head is None:
        return "missing", ["branch-ref-missing"]
    if branch_head == expected_head:
        return "exact", []
    ancestry = checkouts._git_read(
        repo,
        ["merge-base", "--is-ancestor", expected_head, branch_head],
        check=False,
    )
    if ancestry.returncode == 0:
        return "descendant", []
    if ancestry.returncode == 1:
        return "diverged", ["branch-head-drift"]
    return "unobservable", ["branch-head-ancestry-unobservable"]


def _missing_checkout_observation(binding: dict[str, Any]) -> dict[str, Any]:
    repo = checkouts._resolve_repo(binding["repo_path"])
    common_dir = checkouts._git_common_dir(repo)
    top_level, observed_common, records = checkouts._worktree_records(repo)
    bound_checkout_path, checkout_exists, path_blockers = (
        _lexical_checkout_path_observation(binding["checkout_path"])
    )
    checkout_path = checkouts._safe_path(bound_checkout_path, must_exist=False)
    blockers: list[str] = list(path_blockers)
    if str(top_level) != binding["repo_path"]:
        blockers.append("repository-path-drift")
    if common_dir != observed_common or str(common_dir) != binding["repo_common_dir"]:
        blockers.append("repository-common-dir-drift")
    matches = [
        record
        for record in records
        if Path(record["path"]).resolve(strict=False) == checkout_path
    ]
    if len(matches) > 1:
        blockers.append("checkout-record-ambiguous")
    record = matches[0] if len(matches) == 1 else None
    if checkout_exists:
        blockers.append("checkout-path-present")
    if record is not None:
        if not record.get("prunable"):
            blockers.append("checkout-record-not-prunable")
        if record.get("head") != binding["expected_head"]:
            blockers.append("checkout-record-head-drift")
        if record.get("branch") != binding["expected_branch"]:
            blockers.append("checkout-record-branch-drift")
    branch_ref = f"refs/heads/{binding['expected_branch']}"
    branch_read = checkouts._git_read(
        repo,
        ["rev-parse", "--verify", f"{branch_ref}^{{commit}}"],
        check=False,
    )
    branch_head = branch_read.stdout.strip() if branch_read.returncode == 0 else None
    branch_head_relation, branch_blockers = _branch_head_relation(
        repo, binding["expected_head"], branch_head
    )
    blockers.extend(branch_blockers)
    return {
        "mode": "missing",
        "repository": str(top_level),
        "repo_common_dir": str(common_dir),
        "checkout_path": str(bound_checkout_path),
        "checkout_exists": checkout_exists,
        "worktree_record_present": record is not None,
        "worktree_record": record,
        "branch_ref": branch_ref,
        "branch_head": branch_head,
        "branch_head_relation": branch_head_relation,
        "expected_head": binding["expected_head"],
        "expected_branch": binding["expected_branch"],
        "blockers": sorted(set(blockers)),
    }


def _nul_paths(completed: Any) -> list[str]:
    return sorted(item for item in completed.stdout.split("\0") if item)


def _review_evidence_ignored_roots(
    checkout: Path, *, legacy_adler_target: Path | None = None,
) -> tuple[list[str], list[str]]:
    completed = checkouts._git_read(
        checkout,
        [
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "-z",
        ],
        check=False,
    )
    if completed.returncode != 0:
        return [], ["review-evidence-ignored-status-unobservable"]
    paths = _nul_paths(completed)
    blockers: list[str] = []
    allowed = {f"{_REVIEW_EVIDENCE_DIR}/"}
    if legacy_adler_target is not None:
        # Only the existing exact owner-bound metadata pointer is admissible.
        # Do not dereference the inbox or grant archive/cleanup authority.
        import grabowski_worktree_ensure as worktree_ensure

        try:
            worktree_ensure._validate_adler_sidecar(
                checkout / ".adler", legacy_adler_target
            )
        except (OSError, worktree_ensure.WorktreeEnsureAction):
            blockers.append("review-evidence-legacy-adler-sidecar-invalid")
        else:
            allowed.update({".adler/", ".adler/.gitignore", ".adler/inbox.json"})
    if any(path not in allowed for path in paths):
        blockers.append("review-evidence-ignored-content-outside-allowlist")
    return paths, blockers


def _review_evidence_index_flags(checkout: Path) -> tuple[list[str], list[str]]:
    completed = checkouts._git_read(
        checkout, ["ls-files", "-v", "-z"], check=False
    )
    if completed.returncode != 0:
        return [], ["review-evidence-index-flags-unobservable"]
    entries = sorted(item for item in completed.stdout.split("\0") if item)
    tags = [entry[0] for entry in entries]
    blockers: list[str] = []
    if any(tag.islower() for tag in tags):
        blockers.append("review-evidence-assume-unchanged-present")
    if any(tag.upper() == "S" for tag in tags):
        blockers.append("review-evidence-skip-worktree-present")
    return entries, blockers


def _thread_focus_review_evidence_paths(
    checkout: Path, status: dict[str, Any], *, legacy_adler_target: Path | None = None,
) -> tuple[list[str], list[str]]:
    blockers: list[str] = []
    tracked_entries = checkouts._git_read(
        checkout, ["ls-files", "--stage", "-z"], check=False
    )
    if tracked_entries.returncode != 0:
        blockers.append("review-evidence-tracked-layout-unobservable")
    elif any(
        entry.startswith("160000 ")
        for entry in tracked_entries.stdout.split("\0")
        if entry
    ):
        blockers.append("review-evidence-submodules-present")

    _, index_flag_blockers = _review_evidence_index_flags(checkout)
    blockers.extend(index_flag_blockers)

    for label, arguments in (
        ("unstaged", ["diff", "--quiet", "--no-ext-diff", "--"]),
        ("staged", ["diff", "--cached", "--quiet", "--no-ext-diff", "--"]),
    ):
        completed = checkouts._git_read(checkout, arguments, check=False)
        if completed.returncode not in {0, 1}:
            blockers.append(f"review-evidence-{label}-status-unobservable")
        elif completed.returncode == 1:
            blockers.append(f"review-evidence-{label}-tracked-change")

    untracked = checkouts._git_read(
        checkout,
        ["ls-files", "--others", "--exclude-standard", "-z"],
        check=False,
    )
    if untracked.returncode != 0:
        blockers.append("review-evidence-untracked-status-unobservable")
        untracked_paths: list[str] = []
    else:
        untracked_paths = _nul_paths(untracked)

    _, ignored_root_blockers = _review_evidence_ignored_roots(
        checkout, legacy_adler_target=legacy_adler_target
    )
    blockers.extend(ignored_root_blockers)

    ignored_audits = checkouts._git_read(
        checkout,
        [
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
            "--",
            f"{_REVIEW_EVIDENCE_DIR}/",
        ],
        check=False,
    )
    if ignored_audits.returncode != 0:
        blockers.append("review-evidence-ignored-audits-unobservable")
        ignored_audit_paths: list[str] = []
    else:
        ignored_audit_paths = _nul_paths(ignored_audits)

    paths = sorted(set(untracked_paths) | set(ignored_audit_paths))
    if len(paths) > _REVIEW_EVIDENCE_MAX_FILES:
        blockers.append("review-evidence-file-count-exceeded")
    if (
        status.get("entry_count") != len(untracked_paths)
        or status.get("untracked_count") != len(untracked_paths)
    ):
        blockers.append("review-evidence-status-count-mismatch")
    return paths, blockers


def _review_evidence_filename(raw_path: str) -> str | None:
    relative = Path(raw_path)
    parts = relative.parts
    if (
        relative.is_absolute()
        or len(parts) != 2
        or parts[0] != _REVIEW_EVIDENCE_DIR
        or raw_path != f"{_REVIEW_EVIDENCE_DIR}/{parts[-1]}"
        or parts[-1] in {"", ".", ".."}
    ):
        return None
    return parts[-1]


def _open_review_evidence_root(
    checkout: Path,
) -> tuple[int, os.stat_result | None, list[str]]:
    root = checkout / _REVIEW_EVIDENCE_DIR
    blockers: list[str] = []
    try:
        linked = root.lstat()
    except OSError:
        return -1, None, ["review-evidence-root-unobservable"]
    if stat.S_ISLNK(linked.st_mode):
        return -1, None, ["review-evidence-root-symlink"]
    if not stat.S_ISDIR(linked.st_mode):
        return -1, None, ["review-evidence-root-not-directory"]
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(root, flags)
    except OSError:
        return -1, None, ["review-evidence-root-unobservable"]
    opened = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(opened.st_mode)
        or opened.st_dev != linked.st_dev
        or opened.st_ino != linked.st_ino
    ):
        blockers.append("review-evidence-root-identity-drift")
    return descriptor, opened, blockers


def _hash_review_evidence_file(
    root_descriptor: int, raw_path: str, remaining_bytes: int,
    *, capture: dict[str, bytes] | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    filename = _review_evidence_filename(raw_path)
    if filename is None:
        return None, ["review-evidence-path-outside-allowlist"]
    try:
        linked = os.stat(filename, dir_fd=root_descriptor, follow_symlinks=False)
    except OSError:
        return None, ["review-evidence-file-unobservable"]
    if not stat.S_ISREG(linked.st_mode):
        return None, ["review-evidence-file-not-regular"]
    if linked.st_nlink != 1:
        return None, ["review-evidence-file-hardlinked"]
    if linked.st_size > _REVIEW_EVIDENCE_MAX_FILE_BYTES:
        return None, ["review-evidence-file-size-exceeded"]
    if linked.st_size > remaining_bytes:
        return None, ["review-evidence-total-size-exceeded"]

    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    descriptor = -1
    try:
        descriptor = os.open(filename, flags, dir_fd=root_descriptor)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_dev != linked.st_dev
            or before.st_ino != linked.st_ino
            or before.st_nlink != 1
            or before.st_size != linked.st_size
        ):
            return None, ["review-evidence-file-identity-drift"]
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        observed_bytes = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            observed_bytes += len(chunk)
            if observed_bytes > _REVIEW_EVIDENCE_MAX_FILE_BYTES:
                return None, ["review-evidence-file-size-exceeded"]
            if observed_bytes > remaining_bytes:
                return None, ["review-evidence-total-size-exceeded"]
            digest.update(chunk)
            if capture is not None:
                chunks.append(chunk)
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or before.st_nlink != after.st_nlink
            or observed_bytes != after.st_size
        ):
            return None, ["review-evidence-file-changed-during-read"]
        if capture is not None:
            capture[raw_path] = b"".join(chunks)
        return {
            "path": raw_path,
            "bytes": observed_bytes,
            "sha256": digest.hexdigest(),
        }, []
    except OSError:
        return None, ["review-evidence-file-unobservable"]
    finally:
        if descriptor >= 0:
            os.close(descriptor)



def _review_snapshot_identity(
    checkout_key: str, preview_sha256: str, manifest: dict[str, Any]
) -> dict[str, Any]:
    core = {
        "schema_version": 1,
        "kind": "terminal_review_evidence_snapshot",
        "checkout_key": checkout_key,
        "preview_sha256": preview_sha256,
        "manifest_sha256": manifest["manifest_sha256"],
        "file_count": manifest["file_count"],
        "total_bytes": manifest["total_bytes"],
        "storage": "checkout_database",
        "source_files_frozen": False,
    }
    return {**core, "snapshot_sha256": checkouts._sha256_json(core)}


def _retain_review_snapshot(
    connection: sqlite3.Connection,
    checkout_key: str,
    preview_sha256: str,
    observation: dict[str, Any],
) -> dict[str, Any] | None:
    """Retain bounded evidence bytes in the lifecycle transaction, never in output."""
    manifest = observation.get("review_evidence")
    if not isinstance(manifest, dict) or manifest.get("eligible") is not True:
        return None
    checkout = Path(observation["checkout_path"])
    root_fd, identity, blockers = _open_review_evidence_root(checkout)
    captured: dict[str, bytes] = {}
    try:
        if root_fd < 0 or blockers:
            raise RuntimeError("review evidence snapshot root changed")
        expected_paths = [item["path"] for item in manifest["files"]]
        members, blockers = _review_evidence_root_members(root_fd)
        if blockers or members != expected_paths:
            raise RuntimeError("review evidence snapshot membership changed")
        remaining = _REVIEW_EVIDENCE_MAX_TOTAL_BYTES
        for expected in manifest["files"]:
            observed, blockers = _hash_review_evidence_file(
                root_fd, expected["path"], remaining, capture=captured
            )
            if blockers or observed != expected:
                raise RuntimeError("review evidence snapshot content changed")
            remaining -= expected["bytes"]
        members, blockers = _review_evidence_root_members(root_fd)
        if (
            blockers
            or members != expected_paths
            or not _review_evidence_root_unchanged(checkout, identity)
        ):
            raise RuntimeError("review evidence snapshot root changed during capture")
    finally:
        if root_fd >= 0:
            os.close(root_fd)
    snapshot = _review_snapshot_identity(checkout_key, preview_sha256, manifest)
    # This module owns this additive, private evidence table. It is created only
    # for the admitted review-evidence path; rollback removes partial snapshots.
    connection.execute(
        "CREATE TABLE IF NOT EXISTS terminal_review_evidence ("
        "snapshot_sha256 TEXT NOT NULL, path TEXT NOT NULL, content BLOB NOT NULL, "
        "PRIMARY KEY(snapshot_sha256, path))"
    )
    for path, content in captured.items():
        connection.execute(
            "INSERT INTO terminal_review_evidence(snapshot_sha256, path, content) "
            "VALUES (?, ?, ?)",
            (snapshot["snapshot_sha256"], path, content),
        )
    return snapshot


def _verify_review_snapshot(receipt: dict[str, Any]) -> None:
    snapshot = receipt.get("review_evidence_snapshot")
    if snapshot is None:  # Legacy receipts keep their original evidence contract.
        return
    manifest = receipt.get("review_evidence_manifest")
    if not isinstance(manifest, dict) or snapshot != _review_snapshot_identity(
        receipt["checkout_key"], receipt["preview_sha256"], manifest
    ):
        raise RuntimeError("terminal review evidence snapshot identity is invalid")
    connection = checkouts._readonly_connection(checkouts.CHECKOUT_DB)
    if connection is None:
        raise RuntimeError("terminal review evidence snapshot database is unavailable")
    files = []
    total = 0
    try:
        rows = connection.execute(
            "SELECT path, length(content) AS bytes, substr(content, 1, ?) AS content "
            "FROM terminal_review_evidence WHERE snapshot_sha256=? ORDER BY path LIMIT ?",
            (
                _REVIEW_EVIDENCE_MAX_FILE_BYTES + 1,
                snapshot["snapshot_sha256"],
                _REVIEW_EVIDENCE_MAX_FILES + 1,
            ),
        )
        for row in rows:
            content = row["content"]
            if (
                not isinstance(content, bytes)
                or row["bytes"] != len(content)
                or len(content) > _REVIEW_EVIDENCE_MAX_FILE_BYTES
            ):
                raise RuntimeError("terminal review evidence snapshot content is invalid")
            total += len(content)
            if total > _REVIEW_EVIDENCE_MAX_TOTAL_BYTES:
                raise RuntimeError("terminal review evidence snapshot exceeds budget")
            files.append({
                "path": row["path"], "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            })
    except sqlite3.Error as exc:
        raise RuntimeError("terminal review evidence snapshot is unavailable") from exc
    finally:
        connection.close()
    if (
        len(files) > _REVIEW_EVIDENCE_MAX_FILES
        or files != manifest["files"]
        or len(files) != manifest["file_count"]
        or total != manifest["total_bytes"]
    ):
        raise RuntimeError("terminal review evidence snapshot digest is invalid")


def _review_evidence_root_unchanged(
    checkout: Path, opened: os.stat_result | None
) -> bool:
    if opened is None:
        return False
    try:
        linked = (checkout / _REVIEW_EVIDENCE_DIR).lstat()
    except OSError:
        return False
    return (
        stat.S_ISDIR(linked.st_mode)
        and not stat.S_ISLNK(linked.st_mode)
        and linked.st_dev == opened.st_dev
        and linked.st_ino == opened.st_ino
        and linked.st_mtime_ns == opened.st_mtime_ns
        and linked.st_ctime_ns == opened.st_ctime_ns
    )


def _review_evidence_root_members(root_descriptor: int) -> tuple[list[str], list[str]]:
    try:
        names = sorted(os.listdir(root_descriptor))
    except OSError:
        return [], ["review-evidence-root-members-unobservable"]
    return [f"{_REVIEW_EVIDENCE_DIR}/{name}" for name in names], []


def _thread_focus_review_evidence_observation(
    record: dict[str, Any], status: dict[str, Any], *,
    legacy_adler_target: Path | None = None,
) -> dict[str, Any]:
    checkout = Path(record["path"])
    paths, blockers = _thread_focus_review_evidence_paths(
        checkout, status, legacy_adler_target=legacy_adler_target
    )
    index_flags_before_hash, index_flag_blockers = _review_evidence_index_flags(checkout)
    blockers.extend(index_flag_blockers)
    ignored_roots_before_hash, ignored_root_blockers = _review_evidence_ignored_roots(
        checkout, legacy_adler_target=legacy_adler_target
    )
    blockers.extend(ignored_root_blockers)
    if not paths:
        try:
            (checkout / _REVIEW_EVIDENCE_DIR).lstat()
        except FileNotFoundError:
            core = {
                "schema_version": 1,
                "kind": "thread_focus_review_evidence_manifest",
                "root": _REVIEW_EVIDENCE_DIR,
                "file_count": 0,
                "total_bytes": 0,
                "files": [],
            }
            return {
                **core,
                "manifest_sha256": checkouts._sha256_json(core),
                "classification": "blocked" if blockers else "not_applicable",
                "eligible": False,
                "blockers": sorted(set(blockers)),
            }
        except OSError:
            blockers.append("review-evidence-root-unobservable")

    root_descriptor, root_identity, root_blockers = _open_review_evidence_root(checkout)
    blockers.extend(root_blockers)
    files: list[dict[str, Any]] = []
    total_bytes = 0
    expected_root_members = sorted(
        path for path in paths if _review_evidence_filename(path) is not None
    )
    try:
        if (
            root_descriptor >= 0
            and not root_blockers
            and len(paths) <= _REVIEW_EVIDENCE_MAX_FILES
        ):
            initial_root_members, member_blockers = _review_evidence_root_members(
                root_descriptor
            )
            blockers.extend(member_blockers)
            if initial_root_members != expected_root_members:
                blockers.append("review-evidence-root-membership-drift")
            for raw_path in paths:
                evidence, file_blockers = _hash_review_evidence_file(
                    root_descriptor,
                    raw_path,
                    _REVIEW_EVIDENCE_MAX_TOTAL_BYTES - total_bytes,
                )
                blockers.extend(file_blockers)
                if evidence is None:
                    continue
                total_bytes += int(evidence["bytes"])
                files.append(evidence)
            for evidence in files:
                verified, verification_blockers = _hash_review_evidence_file(
                    root_descriptor,
                    str(evidence["path"]),
                    _REVIEW_EVIDENCE_MAX_TOTAL_BYTES,
                )
                blockers.extend(verification_blockers)
                if verified is not None and verified != evidence:
                    blockers.append("review-evidence-file-changed-after-read")
            final_root_members, member_blockers = _review_evidence_root_members(
                root_descriptor
            )
            blockers.extend(member_blockers)
            if final_root_members != expected_root_members:
                blockers.append("review-evidence-root-membership-drift")
            ignored_roots_after_hash, ignored_root_blockers = _review_evidence_ignored_roots(
                checkout, legacy_adler_target=legacy_adler_target
            )
            blockers.extend(ignored_root_blockers)
            if ignored_roots_after_hash != ignored_roots_before_hash:
                blockers.append("review-evidence-ignored-inventory-drift")
            final_paths, final_path_blockers = _thread_focus_review_evidence_paths(
                checkout, status, legacy_adler_target=legacy_adler_target
            )
            blockers.extend(final_path_blockers)
            if final_paths != paths:
                blockers.append("review-evidence-repository-inventory-drift")
            index_flags_after_hash, index_flag_blockers = _review_evidence_index_flags(
                checkout
            )
            blockers.extend(index_flag_blockers)
            if index_flags_after_hash != index_flags_before_hash:
                blockers.append("review-evidence-index-flags-drift")
            if not _review_evidence_root_unchanged(checkout, root_identity):
                blockers.append("review-evidence-root-changed-during-read")
    finally:
        if root_descriptor >= 0:
            os.close(root_descriptor)

    if len(files) != len(paths):
        blockers.append("review-evidence-manifest-incomplete")
    core = {
        "schema_version": 1,
        "kind": "thread_focus_review_evidence_manifest",
        "root": _REVIEW_EVIDENCE_DIR,
        "file_count": len(files),
        "total_bytes": total_bytes,
        "files": files,
    }
    return {
        **core,
        "manifest_sha256": checkouts._sha256_json(core),
        "classification": (
            "blocked" if blockers else "review_evidence_only" if paths else "not_applicable"
        ),
        "eligible": bool(paths) and not blockers,
        "blockers": sorted(set(blockers)),
    }


def _present_checkout_observation(
    binding: dict[str, Any], *, legacy_lane_id: str | None = None,
) -> dict[str, Any]:
    repo = checkouts._resolve_repo(binding["repo_path"])
    common_dir = checkouts._git_common_dir(repo)
    top_level, observed_common, records = checkouts._worktree_records(repo)
    bound_checkout_path, checkout_exists, path_blockers = (
        _lexical_checkout_path_observation(binding["checkout_path"])
    )
    blockers: list[str] = list(path_blockers)
    try:
        checkout_path = checkouts._safe_path(
            bound_checkout_path, must_exist=checkout_exists
        )
    except (OSError, ValueError):
        checkout_path = bound_checkout_path
        blockers.append("checkout-path-unobservable")
    if not checkout_exists:
        blockers.append("checkout-path-missing")
    if str(top_level) != binding["repo_path"]:
        blockers.append("repository-path-drift")
    if common_dir != observed_common or str(common_dir) != binding["repo_common_dir"]:
        blockers.append("repository-common-dir-drift")
    matches = [
        record
        for record in records
        if Path(record["path"]).resolve(strict=False) == checkout_path.resolve(strict=False)
    ]
    if len(matches) != 1:
        blockers.append(
            "checkout-record-missing" if not matches else "checkout-record-ambiguous"
        )
    record = matches[0] if len(matches) == 1 else None
    branch_ref = f"refs/heads/{binding['expected_branch']}"
    branch_head: str | None = None
    relation = "unobservable"
    status: dict[str, Any] | None = None
    remote_security: dict[str, Any] | None = None
    review_evidence: dict[str, Any] | None = None
    legacy_adler_target: Path | None = None
    if record is not None:
        if record.get("prunable"):
            blockers.append("checkout-record-prunable")
        if record.get("branch") != binding["expected_branch"]:
            blockers.append("checkout-record-branch-drift")
        current_head = record.get("head")
        if not isinstance(current_head, str) or checkouts.GIT_OBJECT_RE.fullmatch(current_head) is None:
            blockers.append("checkout-record-head-unobservable")
        else:
            branch_head = current_head
            relation, relation_blockers = _branch_head_relation(
                repo, binding["expected_head"], current_head
            )
            blockers.extend(relation_blockers)
        branch_read = checkouts._git_read(
            repo,
            ["rev-parse", "--verify", f"{branch_ref}^{{commit}}"],
            check=False,
        )
        ref_head = branch_read.stdout.strip() if branch_read.returncode == 0 else None
        if ref_head is None:
            blockers.append("branch-ref-missing")
        elif branch_head is not None and ref_head != branch_head:
            blockers.append("branch-ref-head-drift")
        status = checkouts._worktree_status(record)
        source = binding.get("source")
        source_is_thread_focus = (
            isinstance(source, dict) and source.get("kind") == "thread_focus"
        )
        if source_is_thread_focus:
            if legacy_lane_id is not None and os.path.lexists(checkout_path / ".adler"):
                import grabowski_worktree_ensure as worktree_ensure

                legacy_adler_target = worktree_ensure._grosser_adler_inbox_root() / f"{legacy_lane_id}.json"
            observed_review_evidence = _thread_focus_review_evidence_observation(
                record, status, legacy_adler_target=legacy_adler_target,
            )
            if observed_review_evidence.get("classification") != "not_applicable":
                review_evidence = observed_review_evidence
            blockers.extend(observed_review_evidence.get("blockers", []))

            refreshed_top_level, refreshed_common, refreshed_records = checkouts._worktree_records(repo)
            refreshed_matches = [
                candidate
                for candidate in refreshed_records
                if Path(candidate["path"]).resolve(strict=False)
                == checkout_path.resolve(strict=False)
            ]
            if (
                str(refreshed_top_level) != str(top_level)
                or refreshed_common != observed_common
            ):
                blockers.append("checkout-repository-drift-after-review-evidence")
            if len(refreshed_matches) != 1:
                blockers.append("checkout-record-drift-after-review-evidence")
            else:
                refreshed_record = refreshed_matches[0]
                refreshed_head = refreshed_record.get("head")
                if refreshed_record.get("prunable"):
                    blockers.append("checkout-record-prunable")
                if refreshed_record.get("branch") != binding["expected_branch"]:
                    blockers.append("checkout-branch-drift-after-review-evidence")
                if refreshed_head != record.get("head"):
                    blockers.append("checkout-head-drift-after-review-evidence")
                refreshed_branch_read = checkouts._git_read(
                    repo,
                    ["rev-parse", "--verify", f"{branch_ref}^{{commit}}"],
                    check=False,
                )
                refreshed_ref_head = (
                    refreshed_branch_read.stdout.strip()
                    if refreshed_branch_read.returncode == 0
                    else None
                )
                if refreshed_ref_head != ref_head:
                    blockers.append("branch-ref-drift-after-review-evidence")
                refreshed_status = checkouts._worktree_status(refreshed_record)
                if refreshed_status != status:
                    blockers.append("checkout-status-drift-after-review-evidence")
                record = refreshed_record
                status = refreshed_status
                ref_head = refreshed_ref_head
                if (
                    not isinstance(refreshed_head, str)
                    or checkouts.GIT_OBJECT_RE.fullmatch(refreshed_head) is None
                ):
                    branch_head = None
                    relation = "unobservable"
                    blockers.append("checkout-record-head-unobservable")
                else:
                    branch_head = refreshed_head
                    relation, relation_blockers = _branch_head_relation(
                        repo, binding["expected_head"], refreshed_head
                    )
                    blockers.extend(relation_blockers)
                if ref_head is None:
                    blockers.append("branch-ref-missing")
                elif branch_head is not None and ref_head != branch_head:
                    blockers.append("branch-ref-head-drift")
        if status.get("dirty") is True:
            if not source_is_thread_focus or (
                not isinstance(review_evidence, dict)
                or review_evidence.get("eligible") is not True
            ):
                blockers.append("checkout-dirty")
        elif status.get("dirty") is not False:
            blockers.append("checkout-status-unobservable")
        remote_security = checkouts._remote_secured_observation(
            record, verify_github_pull_ref=True
        )
        if remote_security.get("remote_secured") is not True:
            blockers.append("checkout-head-not-remote-secured")
    return {
        "mode": "present",
        "repository": str(top_level),
        "repo_common_dir": str(common_dir),
        "checkout_path": str(bound_checkout_path),
        "checkout_exists": checkout_exists,
        "worktree_record_present": record is not None,
        "worktree_record": record,
        "branch_ref": branch_ref,
        "branch_head": branch_head,
        "branch_head_relation": relation,
        "expected_head": binding["expected_head"],
        "expected_branch": binding["expected_branch"],
        "status": status,
        "remote_security": remote_security,
        "review_evidence": review_evidence,
        **({"legacy_adler_sidecar_target": str(legacy_adler_target)} if legacy_adler_target is not None else {}),
        "blockers": sorted(set(blockers)),
    }


def _terminal_checkout_observation(
    binding: dict[str, Any], *, legacy_lane_id: str | None = None,
) -> dict[str, Any]:
    _path, checkout_exists, _blockers = _lexical_checkout_path_observation(
        binding["checkout_path"]
    )
    if checkout_exists:
        if legacy_lane_id is not None:
            return _present_checkout_observation(binding, legacy_lane_id=legacy_lane_id)
        return _present_checkout_observation(binding)
    return _missing_checkout_observation(binding)


def _branch_task_records(checkout_path: Path, branch_key: str) -> list[dict[str, Any]]:
    records = checkouts._task_records([checkout_path])
    known = {record["task_id"] for record in records}
    connection = checkouts._readonly_connection(checkouts.tasks.TASK_DB)
    if connection is None:
        return records
    try:
        rows = connection.execute(
            "SELECT task_id,host,unit,state,cwd,resource_keys_json,lease_owner_id "
            "FROM tasks WHERE state IN ('launching','running') ORDER BY task_id"
        ).fetchall()
    except sqlite3.OperationalError:
        return records
    finally:
        connection.close()
    for row in rows:
        if row["task_id"] in known:
            continue
        try:
            keys = json.loads(row["resource_keys_json"] or "[]")
        except json.JSONDecodeError:
            continue
        if not isinstance(keys, list) or branch_key not in keys:
            continue
        records.append(
            {
                "task_id": row["task_id"],
                "host": row["host"],
                "unit": row["unit"],
                "state": row["state"],
                "cwd": row["cwd"],
                "resource_keys": sorted(item for item in keys if isinstance(item, str)),
                "lease_owner_id": row["lease_owner_id"],
            }
        )
    return sorted(records, key=lambda item: item["task_id"])


def _coordination(
    binding: dict[str, Any], *, ignore_lease_owner: str | None = None
) -> dict[str, Any]:
    checkout_path = Path(binding["checkout_path"])
    repo_path = Path(binding["repo_path"])
    branch_key = f"repo:{repo_path}:branch:{binding['expected_branch']}"
    broad_repo_key = f"repo:{repo_path}"
    leases: list[dict[str, Any]] = []
    for lease in checkouts._read_resource_leases():
        if ignore_lease_owner is not None and lease["owner_id"] == ignore_lease_owner:
            continue
        key = lease["resource_key"]
        if key in {branch_key, broad_repo_key} or checkouts._resource_related(
            key, [checkout_path]
        ):
            leases.append({**lease, "blocking": True})
    tasks = _branch_task_records(checkout_path, branch_key)
    processes = checkouts._processes_under([checkout_path])
    return checkouts._coordination_result(leases, tasks, processes)


def _blocked_followup_capacity_release_authority(
    source_evidence: dict[str, Any], checkout_key: str
) -> dict[str, Any] | None:
    return sources.blocked_followup_binding_authority(
        source_evidence,
        checkout_key,
        require_terminal_task=False,
    )


def _blocked_followup_capacity_release_ready(
    source_evidence: dict[str, Any], checkout_key: str
) -> bool:
    return (
        _blocked_followup_capacity_release_authority(
            source_evidence,
            checkout_key,
        )
        is not None
    )

def _merged_retained_descendant(
    snapshot: dict[str, Any],
    source_evidence: dict[str, Any],
    checkout: dict[str, Any],
    coordination: dict[str, Any],
) -> dict[str, Any] | None:
    """Bind a fresh merged PR head without rewriting the terminal lane receipt.

    This is not a new lane, cleanup, archive, or publication authority. Reuse
    the native publication and historical physical-identity verifiers. Only
    the retained identity advances, under the existing reconciliation CAS.
    """
    binding = snapshot["binding"]
    retention = snapshot["retention"]
    source = binding.get("source")
    lane_id = source.get("id") if isinstance(source, dict) else None
    old_head = binding.get("expected_head")
    new_head = checkout.get("branch_head")
    if (
        binding.get("phase") != "completed_retained"
        or not isinstance(source, dict)
        or source.get("kind") != "work_lane"
        or not isinstance(lane_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", lane_id) is None
        or binding.get("owner_id") != f"lane:{lane_id}"
        or source_evidence.get("kind") != "work_lane"
        or source_evidence.get("source_id") != lane_id
        or source_evidence.get("terminal_state") not in {"pr_opened", "pr_updated"}
        or source_evidence.get("terminal_head_sha") != old_head
        or source_evidence.get("lease_release_ready") is not True
        or type(binding.get("terminal_at_unix")) is not int
        or binding.get("archived_at_unix") is not None
        or snapshot["archive_count"]
        or snapshot.get("identity_catchup") is not None
        or not isinstance(retention, dict)
        or retention.get("expected_head") != old_head
        or retention.get("retention_until_unix") != binding.get("retention_until_unix")
        or retention.get("purpose") != binding.get("purpose")
        or checkout.get("mode") != "present"
        or checkout.get("blockers")
        or checkout.get("branch_head_relation") != "descendant"
        or not isinstance(new_head, str)
        or checkouts.GIT_OBJECT_RE.fullmatch(new_head) is None
        or not isinstance(checkout.get("status"), dict)
        or checkout["status"].get("dirty") is not False
        or coordination.get("blocking") is not False
    ):
        return None

    import grabowski_work_acquire as work_acquire
    import grabowski_physical_checkout as physical_checkout

    record = work_acquire._read_state(work_acquire._state_root() / f"{lane_id}.json")
    if (
        not isinstance(record, dict)
        or record.get("lane_id") != lane_id
        or record.get("receipt_sha256") != source_evidence.get("lane_receipt_sha256")
        or record.get("lifecycle_source") != source
    ):
        return None
    # The native verifier authenticates the historical publication against the
    # original assessment; a PR number inferred from branch names is not enough.
    assessment = work_acquire._terminal_closeout_assessment(record)
    if (
        not isinstance(assessment, dict)
        or assessment.get("assessment_sha256") != source_evidence.get("assessment_sha256")
        or assessment.get("terminal_head_sha") != old_head
    ):
        return None
    wrapper = record["terminal_closeout"]
    publication = wrapper.get("published_pr")
    physical = wrapper.get("checkout_physical_identity")
    lifecycle = (record.get("worktree_receipt") or {}).get("lifecycle")
    if (
        not isinstance(publication, dict)
        or publication.get("repository") != binding["repo_path"]
        or publication.get("checkout_path") != binding["checkout_path"]
        or publication.get("branch") != binding["expected_branch"]
        or publication.get("head_sha") != old_head
        or not isinstance(physical, dict)
        or not isinstance(lifecycle, dict)
        or lifecycle.get("checkout_key") != binding["checkout_key"]
        or lifecycle.get("owner_id") != binding["owner_id"]
        or lifecycle.get("source") != source
    ):
        return None

    # Ordinary porcelain status can hide tracked changes under index flags or
    # submodule-ignore configuration. The retained-identity exception must
    # not treat such an unobservable dirty state as clean.
    index_entries, index_blockers = _review_evidence_index_flags(
        Path(binding["checkout_path"])
    )
    if index_blockers:
        return None
    status = checkouts._git_read(
        Path(binding["checkout_path"]),
        ["status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"],
        check=False,
    )
    if status.returncode != 0 or status.stdout:
        return None
    repo = Path(binding["repo_path"])
    for ancestor in {old_head, publication.get("published_head_sha", old_head)}:
        # Do not let local Git replace refs manufacture ancestry.
        proof = work_acquire._git_runner(
            repo, ["--no-replace-objects", "merge-base", "--is-ancestor", ancestor, new_head],
        )
        if proof.get("returncode") != 0 or proof.get("timed_out") or proof.get("stdout_truncated"):
            return None
    observed_physical = physical_checkout.verify_physical_checkout_identity(
        physical, allow_historical_device_remap=True
    )
    if (
        observed_physical["root"]["path"] != binding["checkout_path"]
        or observed_physical["common_dir"]["path"] != binding["repo_common_dir"]
    ):
        return None
    # Use the same native PR identity check as the descendant handoff. Unlike
    # that path, require MERGED and an unchanged head branch even after merge.
    try:
        merged = work_acquire._github_pr_exact_head(
            repo, pr_number=publication["pr_number"],
            branch=binding["expected_branch"], head=new_head,
            required_state="MERGED", require_ready_same_repo=True,
        )
    except RuntimeError:
        return None
    if merged.get("head_ref_name") != binding["expected_branch"]:
        return None
    remote = checkout.get("remote_security")
    exact_ref = f"github:{merged['repository']}:refs/pull/{publication['pr_number']}/head"
    if (
        not isinstance(remote, dict)
        or remote.get("remote_secured_relation") != "exact_merged_pull_head"
        or remote.get("remote_secured_head") != new_head
        or remote.get("remote_secured_refs") != [exact_ref]
    ):
        # A local remote-tracking ref is not a native exact merged pull ref.
        # Obtain the established live pull-ref proof if the fast path hid it.
        remote = checkouts._github_pull_ref_secured_observation(
            repo, branch=binding["expected_branch"], head=new_head,
            timeout_seconds=checkouts.DEFAULT_GIT_READ_TIMEOUT_SECONDS,
        )
    if (
        remote.get("remote_secured") is not True
        or remote.get("remote_secured_relation") != "exact_merged_pull_head"
        or remote.get("remote_secured_head") != new_head
        or remote.get("remote_secured_refs") != [exact_ref]
        or remote.get("error") is not None
    ):
        return None
    return {
        "kind": "merged_retained_descendant",
        "historical_publication": publication,
        "historical_lane_receipt_sha256": record["receipt_sha256"],
        "physical_checkout": observed_physical,
        "index_flags_sha256": checkouts._sha256_json(index_entries),
        "merged_publication": merged,
        "remote_security": remote,
    }


def _merged_retained_missing_followup(
    snapshot: dict[str, Any],
    source_evidence: dict[str, Any],
    checkout: dict[str, Any],
    predecessor: dict[str, Any] | None,
) -> bool:
    """Reuse only the exact persisted merged-head proof after external absence.

    _record verifies the predecessor digest before it can reach this path.
    Do not infer publication from a new descendant, or update the historical
    lane's terminal head. The existing receipt chain and CAS bind the proof.
    """
    if not isinstance(predecessor, dict):
        return False
    proof = predecessor.get("merged_terminal_descendant")
    if not isinstance(proof, dict) or proof.get("kind") != "merged_retained_descendant":
        return False
    publication = proof.get("merged_publication")
    binding = snapshot["binding"]
    head = binding["expected_head"]
    # A supported completed-retained handoff changes only ownership and
    # update timestamps. _snapshot has already bound both current rows to
    # the same owner; apply authorizes that owner and CAS-checks both full
    # current rows. Historical publication identity is owner-independent.
    def same_retained_identity(previous: Any, current: Any) -> bool:
        if not isinstance(previous, dict) or not isinstance(current, dict):
            return False
        mutable = {"owner_id", "updated_at_unix"}
        return (
            {k: v for k, v in previous.items() if k not in mutable}
            == {k: v for k, v in current.items() if k not in mutable}
            and type(previous.get("updated_at_unix")) is int
            and type(current.get("updated_at_unix")) is int
            and current["updated_at_unix"] >= previous["updated_at_unix"]
        )

    return (
        _reconciliation_mode(predecessor) == "present_retained"
        and isinstance(publication, dict)
        and publication.get("head_sha") == head
        and predecessor.get("branch_head_rebind") == {
            "relation": "descendant",
            "from_head": source_evidence.get("terminal_head_sha"),
            "to_head": head,
        }
        and same_retained_identity(predecessor.get("binding_after"), binding)
        and same_retained_identity(predecessor.get("retention_after"), snapshot["retention"])
        and isinstance(binding.get("owner_id"), str)
        and bool(binding["owner_id"])
        and binding["owner_id"] == snapshot["retention"].get("owner_id")
        and predecessor.get("source_evidence") == source_evidence
        and proof.get("historical_lane_receipt_sha256") == source_evidence.get("lane_receipt_sha256")
        and checkout.get("mode") == "missing"
        and checkout.get("branch_head_relation") == "exact"
        and checkout.get("branch_head") == head
        and not checkout.get("blockers")
    )


def _preview_state(
    checkout_key: str, *, ignore_lease_owner: str | None = None
) -> dict[str, Any]:
    key = _checkout_key(checkout_key)
    existing = _record(key)
    snapshot = _snapshot(key)
    binding = snapshot["binding"]
    superseded_receipt_sha256: str | None = None
    superseded_receipt: dict[str, Any] | None = None
    if existing is not None:
        existing_mode = _reconciliation_mode(existing["receipt"])
        _path, checkout_exists, path_blockers = _lexical_checkout_path_observation(
            binding["checkout_path"]
        )
        may_follow_present_with_missing = (
            existing_mode == "present_retained"
            and binding["phase"] == "completed_retained"
            and checkout_exists is False
            and not path_blockers
        )
        if may_follow_present_with_missing:
            superseded_receipt_sha256 = existing["receipt_sha256"]
            superseded_receipt = existing["receipt"]
        else:
            return {
                "schema_version": SCHEMA_VERSION,
                "kind": "checkout_terminal_reconciliation_preview",
                "status": "already_applied",
                "checkout_key": key,
                "safe_to_apply": False,
                "existing_receipt": existing["receipt"],
                "does_not_establish": [
                    "archive_or_cleanup_authority",
                    "branch_or_ref_deletion_authority",
                ],
            }
    if binding["phase"] not in _ALLOWED_SOURCE_PHASES:
        raise RuntimeError("only active or completed-retained bindings may be reconciled")
    source_evidence = sources.source_terminal_evidence(binding)
    recovery = snapshot.get("legacy_retention_recovery")
    checkout = (
        _terminal_checkout_observation(binding, legacy_lane_id=recovery["lane_id"])
        if recovery is not None else _terminal_checkout_observation(binding)
    )
    coordination = _coordination(binding, ignore_lease_owner=ignore_lease_owner)
    blockers = list(checkout["blockers"])
    if recovery is not None:
        lanes = source_evidence.get("work_lanes")
        lane = lanes[0] if isinstance(lanes, list) and len(lanes) == 1 else None
        if (
            source_evidence.get("kind") != "thread_focus"
            or source_evidence.get("source_id") != binding["source"]["id"]
            or source_evidence.get("terminal_state") != "completed_without_current_obligation"
            or source_evidence.get("completion_basis") != "terminal_work_lanes"
            or not isinstance(lane, dict)
            or lane.get("lane_id") != recovery["lane_id"]
            or lane.get("terminal_state") != "no_change_proven"
            or lane.get("terminal_head_sha") != binding["expected_head"]
            or lane.get("assessment_sha256") != recovery["assessment_sha256"]
            or not isinstance(lane.get("terminal_closeout_audit_record_sha256"), str)
            or checkouts.SHA256_RE.fullmatch(lane["terminal_closeout_audit_record_sha256"]) is None
        ):
            blockers.append("legacy-missing-retention-source-not-exact")
        status = checkout.get("status")
        if (
            existing is not None
            or checkout.get("mode") != "present"
            or checkout.get("branch_head_relation") != "exact"
            or checkout.get("branch_head") != binding["expected_head"]
            or not isinstance(status, dict)
            or status.get("dirty") is not False
        ):
            blockers.append("legacy-missing-retention-checkout-not-exact")
    if snapshot["identity_catchup"] is not None and checkout.get("mode") != "present":
        blockers.append("thread-focus-retention-head-catchup-requires-present-checkout")
    if snapshot["archive_count"]:
        blockers.append("archive-record-present")
    source = binding.get("source")
    source_is_work_lane = (
        isinstance(source, dict) and source.get("kind") == "work_lane"
    )
    source_is_thread_focus = (
        isinstance(source, dict) and source.get("kind") == "thread_focus"
    )
    blocked_followup_capacity_authority: dict[str, Any] | None = None
    merged_descendant = (
        _merged_retained_descendant(snapshot, source_evidence, checkout, coordination)
        if existing is None and not blockers and recovery is None else None
    )
    merged_missing_followup = (
        not blockers
        and _merged_retained_missing_followup(
            snapshot, source_evidence, checkout, superseded_receipt
        )
    )
    if checkout.get("mode") == "present":
        if binding["phase"] != "active" and merged_descendant is None:
            blockers.append("present-checkout-not-active")
        if source_is_work_lane:
            if source_evidence.get("lease_release_ready") is not True:
                if source_evidence.get("terminal_state") == "blocked_with_durable_followup":
                    blocked_followup_capacity_authority = (
                        _blocked_followup_capacity_release_authority(
                            source_evidence,
                            key,
                        )
                    )
                    if blocked_followup_capacity_authority is None:
                        blockers.append("work-lane-durable-followup-binding-missing")
                else:
                    blockers.append("work-lane-lease-release-not-ready")
        elif source_is_thread_focus:
            if source_evidence.get("terminal_state") != "completed_without_current_obligation":
                blockers.append("thread-focus-terminal-evidence-invalid")
            retained_identity = binding if recovery is not None else snapshot["retention"]
            if checkout.get("branch_head") != retained_identity.get("expected_head"):
                blockers.append("thread-focus-head-not-retention-bound")
            status = checkout.get("status")
            review_evidence = checkout.get("review_evidence")
            if isinstance(status, dict) and status.get("dirty") is True:
                if not isinstance(review_evidence, dict) or review_evidence.get("eligible") is not True:
                    blockers.append("thread-focus-review-evidence-not-admissible")
        else:
            blockers.append("present-checkout-source-not-work-lane")
    if source_is_work_lane:
        terminal_head = source_evidence.get("terminal_head_sha")
        if terminal_head is not None:
            if (
                not isinstance(terminal_head, str)
                or checkouts.GIT_OBJECT_RE.fullmatch(terminal_head) is None
            ):
                blockers.append("work-lane-terminal-head-invalid")
            elif (
                checkout.get("branch_head") != terminal_head
                and merged_descendant is None
                and not merged_missing_followup
            ):
                blockers.append("work-lane-head-after-terminal-closeout")
    if coordination["blocking"]:
        blockers.append("active-coordination")
    stable = {
        "schema_version": SCHEMA_VERSION,
        "kind": "checkout_terminal_reconciliation_preview",
        "status": "ready" if not blockers else "blocked",
        "checkout_key": key,
        "binding": binding,
        "binding_sha256": snapshot["binding_sha256"],
        "retention": snapshot["retention"],
        "retention_sha256": snapshot["retention_sha256"],
        "identity_catchup": snapshot["identity_catchup"],
        **({"merged_terminal_descendant": merged_descendant} if merged_descendant is not None else {}),
        **({"merged_terminal_missing_followup": True} if merged_missing_followup else {}),
        **({"legacy_retention_recovery": recovery} if recovery is not None else {}),
        "source_evidence": source_evidence,
        **(
            {
                "blocked_followup_capacity_authority": (
                    blocked_followup_capacity_authority
                )
            }
            if blocked_followup_capacity_authority is not None
            else {}
        ),
        "checkout_observation": checkout,
        "coordination": coordination,
        "blockers": sorted(set(blockers)),
        "safe_to_apply": not blockers,
        "supersedes_reconciliation_receipt_sha256": superseded_receipt_sha256,
        "supersedes_reconciliation_receipt": superseded_receipt,
        "does_not_establish": [
            "archive_or_cleanup_authority",
            "branch_or_ref_deletion_authority",
            "historical_checkout_content",
            "permission_to_remove_retention_or_binding_rows",
            "permission_to_modify_or_delete_review_evidence",
        ],
    }
    return stable


def _bind_preview(state: dict[str, Any], created_at_unix: int) -> dict[str, Any]:
    if state.get("status") == "already_applied":
        return state
    material = {
        **state,
        "preview_created_at_unix": created_at_unix,
        "preview_expires_at_unix": created_at_unix + PREVIEW_TTL_SECONDS,
    }
    return {**material, "preview_sha256": checkouts._sha256_json(material)}


def preview(
    checkout_key: str, *, ignore_lease_owner: str | None = None
) -> dict[str, Any]:
    return _bind_preview(
        _preview_state(checkout_key, ignore_lease_owner=ignore_lease_owner),
        checkouts._now(),
    )


def _replay(
    checkout_key: str, owner_id: str, expected_preview_sha256: str
) -> dict[str, Any] | None:
    existing = _record(checkout_key)
    if existing is None:
        return None
    existing_mode = _reconciliation_mode(existing["receipt"])
    if existing["owner_id"] != owner_id:
        if existing_mode == "present_retained":
            # A completed-retained owner handoff changes lifecycle/retention
            # authority without rewriting the historical reconciliation receipt.
            # Let the fresh binding-owner check decide a later missing follow-up.
            return None
        raise PermissionError("terminal reconciliation belongs to another owner")
    if existing["preview_sha256"] != expected_preview_sha256:
        if existing_mode == "present_retained":
            return None
        raise RuntimeError("terminal reconciliation replay preview digest drift")
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "checkout_terminal_reconciliation_result",
        "status": "already_applied",
        "idempotent_replay": True,
        "receipt": existing["receipt"],
    }


def apply(
    checkout_key: str,
    owner_id: str,
    expected_preview_sha256: str,
    preview_created_at_unix: int,
    confirmation: str,
) -> dict[str, Any]:
    key = _checkout_key(checkout_key)
    owner = checkouts._owner(owner_id)
    preview_sha256 = checkouts._validate_sha256(
        expected_preview_sha256, "expected_preview_sha256"
    )
    if confirmation != CONFIRMATION:
        raise ValueError(f"confirmation must be exactly {CONFIRMATION!r}")
    if (
        isinstance(preview_created_at_unix, bool)
        or not isinstance(preview_created_at_unix, int)
        or preview_created_at_unix < 0
    ):
        raise ValueError("preview_created_at_unix must be a non-negative integer")
    now = checkouts._now()
    if not preview_created_at_unix <= now <= preview_created_at_unix + PREVIEW_TTL_SECONDS:
        raise RuntimeError("terminal reconciliation preview is expired or from the future")
    replay = _replay(key, owner, preview_sha256)
    if replay is not None:
        return replay
    planned = _bind_preview(_preview_state(key), preview_created_at_unix)
    if planned.get("preview_sha256") != preview_sha256:
        raise RuntimeError("terminal reconciliation preview is stale")
    if planned.get("safe_to_apply") is not True:
        raise RuntimeError(
            "terminal reconciliation is blocked: " + ",".join(planned.get("blockers", []))
        )
    if planned["binding"]["owner_id"] != owner:
        raise PermissionError("checkout lifecycle binding is owned by another owner")
    operation_owner = f"checkout-terminal:{uuid.uuid4().hex[:20]}"
    resource_keys = sorted(
        {
            f"path:{planned['binding']['checkout_path']}",
            f"repo:{planned['binding']['repo_path']}:branch:{planned['binding']['expected_branch']}",
        }
    )
    lease = checkouts.resources.acquire_resources(
        operation_owner,
        resource_keys,
        purpose=f"terminal reconciliation for checkout {key}",
        ttl_seconds=checkouts.OPERATION_LEASE_TTL_SECONDS,
        metadata={
            "checkout_key": key,
            "durable_owner_id": owner,
            "preview_sha256": preview_sha256,
            "source_evidence_sha256": planned["source_evidence"]["evidence_sha256"],
        },
    )
    binding_source = planned["binding"].get("source")
    source_lock = (
        sources.operator_obligation._state_lock()
        if isinstance(binding_source, dict)
        and binding_source.get("kind") == "thread_focus"
        else nullcontext()
    )
    if (
        planned.get("merged_terminal_descendant") is not None
        or planned.get("merged_terminal_missing_followup") is True
    ):
        import grabowski_work_acquire as work_acquire

        source_lock = work_acquire._lane_lock(binding_source["id"])
    result: dict[str, Any] | None = None
    try:
        with source_lock, checkouts._operation_lock():
            current = _bind_preview(
                _preview_state(key, ignore_lease_owner=operation_owner),
                preview_created_at_unix,
            )
            if current.get("preview_sha256") != preview_sha256:
                raise RuntimeError("terminal reconciliation changed after lease acquisition")
            applied_at = checkouts._now()
            with closing(checkouts._database()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                commit_bound = _bind_preview(
                    _preview_state(key, ignore_lease_owner=operation_owner),
                    preview_created_at_unix,
                )
                if commit_bound.get("preview_sha256") != preview_sha256:
                    connection.rollback()
                    raise RuntimeError(
                        "terminal reconciliation changed at commit boundary"
                    )
                planned = commit_bound
                review_snapshot = _retain_review_snapshot(
                    connection, key, preview_sha256, planned["checkout_observation"]
                )
                prior_row = connection.execute(
                    "SELECT owner_id, preview_sha256, receipt_json, receipt_sha256 "
                    "FROM terminal_reconciliations WHERE checkout_key=?",
                    (key,),
                ).fetchone()
                superseded_receipt: dict[str, Any] | None = None
                superseded_receipt_sha256: str | None = None
                if prior_row is not None:
                    same_owner = prior_row["owner_id"] == owner
                    if prior_row["preview_sha256"] == preview_sha256:
                        if not same_owner:
                            raise PermissionError(
                                "terminal reconciliation replay belongs to another owner"
                            )
                        connection.rollback()
                        replay = _replay(key, owner, preview_sha256)
                        if replay is None:
                            raise RuntimeError("terminal reconciliation replay disappeared")
                        return replay
                    try:
                        prior_receipt = json.loads(prior_row["receipt_json"])
                    except json.JSONDecodeError as exc:
                        raise RuntimeError(
                            "terminal reconciliation predecessor receipt is invalid"
                        ) from exc
                    expected_predecessor = planned.get(
                        "supersedes_reconciliation_receipt_sha256"
                    )
                    predecessor_is_present = (
                        isinstance(prior_receipt, dict)
                        and _reconciliation_mode(prior_receipt) == "present_retained"
                        and expected_predecessor == prior_row["receipt_sha256"]
                        and prior_receipt.get("receipt_sha256")
                        == prior_row["receipt_sha256"]
                    )
                    handoff_supersession = (
                        predecessor_is_present
                        and not same_owner
                        and planned["binding"]["owner_id"] == owner
                        and planned["binding"]["phase"] == "completed_retained"
                    )
                    if not predecessor_is_present:
                        raise RuntimeError(
                            "terminal reconciliation predecessor changed or is not supersedable"
                        )
                    if not same_owner and not handoff_supersession:
                        raise PermissionError(
                            "terminal reconciliation predecessor belongs to another owner"
                        )
                    superseded_receipt = prior_receipt
                    superseded_receipt_sha256 = prior_row["receipt_sha256"]
                binding_row = connection.execute(
                    "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                    (key,),
                ).fetchone()
                retention_row = connection.execute(
                    "SELECT * FROM retention WHERE checkout_key=?",
                    (key,),
                ).fetchone()
                recovery = planned.get("legacy_retention_recovery")
                if binding_row is None or (retention_row is None and recovery is None):
                    raise RuntimeError("checkout lifecycle state disappeared before apply")
                binding_before = checkouts._lifecycle_public(binding_row)
                retention_before = (
                    None if retention_row is None else checkouts._retention_public(retention_row)
                )
                if (
                    checkouts._sha256_json(binding_before) != planned["binding_sha256"]
                    or checkouts._sha256_json(retention_before) != planned["retention_sha256"]
                ):
                    raise RuntimeError("checkout lifecycle CAS preimage changed")
                checkout_observation = planned["checkout_observation"]
                mode = checkout_observation.get("mode")
                if mode not in {"missing", "present"}:
                    raise RuntimeError("terminal reconciliation checkout mode is invalid")
                target_phase = (
                    "completed_retained"
                    if mode == "present"
                    else "externally_terminal_missing"
                )
                relation = checkout_observation.get("branch_head_relation")
                rebind_head = (
                    checkout_observation.get("branch_head")
                    if relation == "descendant"
                    else binding_before["expected_head"]
                )
                if not isinstance(rebind_head, str):
                    raise RuntimeError("terminal reconciliation lacks an exact terminal head")
                lifecycle_updated_at = max(
                    applied_at, int(binding_before["updated_at_unix"]) + 1
                )
                updated = connection.execute(
                    """
                    UPDATE lifecycle_bindings
                    SET phase=?,
                        expected_head=?,
                        terminal_at_unix=COALESCE(terminal_at_unix, ?),
                        archived_at_unix=NULL,
                        updated_at_unix=?
                    WHERE checkout_key=? AND owner_id=? AND phase=?
                      AND expected_head=? AND updated_at_unix=?
                    """,
                    (
                        target_phase,
                        rebind_head,
                        applied_at,
                        lifecycle_updated_at,
                        key,
                        owner,
                        binding_before["phase"],
                        binding_before["expected_head"],
                        binding_before["updated_at_unix"],
                    ),
                )
                if updated.rowcount != 1:
                    raise RuntimeError("checkout lifecycle CAS transition was not applied exactly")
                if recovery is not None:
                    # Missing is part of the CAS preimage, not an expired owner
                    # takeover. Insert only this exact historical reservation.
                    # New timestamps describe recovery; never invent old ones.
                    if (
                        retention_before is not None
                        or mode != "present"
                        or relation != "exact"
                        or rebind_head != binding_before["expected_head"]
                    ):
                        raise RuntimeError("legacy missing retention recovery preimage drifted")
                    connection.execute(
                        """
                        INSERT INTO retention(
                            checkout_key, repo_common_dir, repo_path, checkout_path,
                            owner_id, purpose, retention_until_unix, expected_head,
                            expected_branch, created_at_unix, updated_at_unix
                        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            key, binding_before["repo_common_dir"],
                            binding_before["repo_path"], binding_before["checkout_path"],
                            owner, binding_before["purpose"],
                            binding_before["retention_until_unix"],
                            rebind_head, binding_before["expected_branch"],
                            applied_at, applied_at,
                        ),
                    )
                elif rebind_head != retention_before["expected_head"]:
                    retention_updated_at = max(
                        applied_at, int(retention_before["updated_at_unix"]) + 1
                    )
                    retention_updated = connection.execute(
                        """
                        UPDATE retention
                        SET expected_head=?, updated_at_unix=?
                        WHERE checkout_key=? AND owner_id=? AND expected_head=?
                          AND updated_at_unix=?
                        """,
                        (
                            rebind_head,
                            retention_updated_at,
                            key,
                            owner,
                            retention_before["expected_head"],
                            retention_before["updated_at_unix"],
                        ),
                    )
                    if retention_updated.rowcount != 1:
                        raise RuntimeError("checkout retention head rebind was not applied exactly")
                binding_after_row = connection.execute(
                    "SELECT * FROM lifecycle_bindings WHERE checkout_key=?",
                    (key,),
                ).fetchone()
                retention_after_row = connection.execute(
                    "SELECT * FROM retention WHERE checkout_key=?",
                    (key,),
                ).fetchone()
                if binding_after_row is None or retention_after_row is None:
                    raise RuntimeError("checkout lifecycle post-state disappeared")
                binding_after = checkouts._lifecycle_public(binding_after_row)
                retention_after = checkouts._retention_public(retention_after_row)
                identity_catchup = planned.get("identity_catchup")
                if identity_catchup is not None:
                    binding_source = binding_before.get("source")
                    if (
                        not isinstance(identity_catchup, dict)
                        or identity_catchup.get("kind")
                        != "thread_focus_retention_head_catchup"
                        or mode != "present"
                        or not isinstance(binding_source, dict)
                        or binding_source.get("kind") != "thread_focus"
                        or identity_catchup.get("binding_expected_head")
                        != binding_before.get("expected_head")
                        or identity_catchup.get("retention_expected_head")
                        != retention_before.get("expected_head")
                        or rebind_head != retention_before.get("expected_head")
                        or rebind_head == binding_before.get("expected_head")
                        or binding_after.get("expected_head") != rebind_head
                        or retention_after.get("expected_head")
                        != retention_before.get("expected_head")
                    ):
                        raise RuntimeError(
                            "thread-focus retention head catch-up receipt drifted"
                        )
                branch_head_rebind = (
                    {
                        "relation": "descendant",
                        "from_head": binding_before["expected_head"],
                        "to_head": rebind_head,
                    }
                    if rebind_head != binding_before["expected_head"]
                    and identity_catchup is None
                    else None
                )
                merged_descendant = planned.get("merged_terminal_descendant")
                if merged_descendant is not None:
                    if (
                        binding_before["phase"] != "completed_retained"
                        or target_phase != "completed_retained"
                        or rebind_head != merged_descendant["merged_publication"]["head_sha"]
                        or binding_after["terminal_at_unix"] != binding_before["terminal_at_unix"]
                        or retention_after["retention_until_unix"] != retention_before["retention_until_unix"]
                        or binding_after["owner_id"] != binding_before["owner_id"]
                    ):
                        raise RuntimeError("merged terminal descendant CAS drifted")
                    effects = ["merged_terminal_identity_reconciled"]
                else:
                    effects = ["lifecycle_phase_transition"]
                    if mode == "present":
                        effects.append("active_capacity_release")
                if recovery is not None:
                    effects.append("legacy_missing_retention_recovered")
                if branch_head_rebind is not None:
                    effects.append("terminal_head_rebind")
                if identity_catchup is not None:
                    effects.append("thread_focus_retention_head_catchup")
                if review_snapshot is not None:
                    effects.append("review_evidence_snapshot_retained")
                receipt_core = {
                    "schema_version": SCHEMA_VERSION,
                    "kind": "checkout_terminal_reconciliation_receipt",
                    "checkout_key": key,
                    "reconciliation_mode": (
                        "present_retained" if mode == "present" else "missing_external"
                    ),
                    "checkout_preserved": mode == "present",
                    "owner_id": owner,
                    "binding_before": binding_before,
                    "binding_before_sha256": planned["binding_sha256"],
                    "binding_after": binding_after,
                    "binding_after_sha256": checkouts._sha256_json(binding_after),
                    "retention_before": retention_before,
                    "retention_sha256": planned["retention_sha256"],
                    "retention_before_sha256": planned["retention_sha256"],
                    "retention_after": retention_after,
                    "retention_after_sha256": checkouts._sha256_json(retention_after),
                    **({"legacy_retention_recovery": recovery} if recovery is not None else {}),
                    "branch_head_rebind": branch_head_rebind,
                    **({"merged_terminal_descendant": merged_descendant} if merged_descendant is not None else {}),
                    "identity_catchup": planned.get("identity_catchup"),
                    "review_evidence_manifest": checkout_observation.get("review_evidence"),
                    "review_evidence_snapshot": review_snapshot,
                    "checkout_observation_sha256": checkouts._sha256_json(checkout_observation),
                    "source_evidence": planned["source_evidence"],
                    "source_evidence_sha256": planned["source_evidence"]["evidence_sha256"],
                    "preview_sha256": preview_sha256,
                    "preview_created_at_unix": preview_created_at_unix,
                    "applied_at_unix": applied_at,
                    "resource_keys": resource_keys,
                    "effects": effects,
                    "does_not_establish": [
                        "archive_or_cleanup_authority",
                        "branch_or_ref_deletion_authority",
                        "historical_checkout_content",
                        "permission_to_delete_binding_or_retention_rows",
                        "permission_to_modify_or_delete_review_evidence",
                        "immutable_live_review_evidence_files",
                    ],
                }
                if superseded_receipt is not None:
                    receipt_core["supersedes_reconciliation_receipt_sha256"] = (
                        superseded_receipt_sha256
                    )
                    receipt_core["supersedes_reconciliation_receipt"] = superseded_receipt
                receipt = {
                    **receipt_core,
                    "receipt_sha256": checkouts._sha256_json(receipt_core),
                }
                row_values = (
                    owner,
                    planned["binding_sha256"],
                    planned["retention_sha256"],
                    checkouts._canonical_json(planned["source_evidence"]),
                    planned["source_evidence"]["evidence_sha256"],
                    preview_sha256,
                    preview_created_at_unix,
                    applied_at,
                    checkouts._canonical_json(receipt),
                    receipt["receipt_sha256"],
                )
                if superseded_receipt is None:
                    connection.execute(
                        """
                        INSERT INTO terminal_reconciliations(
                            checkout_key, owner_id, binding_before_sha256,
                            retention_sha256, source_evidence_json,
                            source_evidence_sha256, preview_sha256,
                            preview_created_at_unix, applied_at_unix,
                            receipt_json, receipt_sha256
                        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (key, *row_values),
                    )
                else:
                    replaced = connection.execute(
                        """
                        UPDATE terminal_reconciliations
                        SET owner_id=?, binding_before_sha256=?, retention_sha256=?,
                            source_evidence_json=?, source_evidence_sha256=?,
                            preview_sha256=?, preview_created_at_unix=?, applied_at_unix=?,
                            receipt_json=?, receipt_sha256=?
                        WHERE checkout_key=? AND receipt_sha256=?
                        """,
                        (
                            *row_values,
                            key,
                            superseded_receipt_sha256,
                        ),
                    )
                    if replaced.rowcount != 1:
                        raise RuntimeError(
                            "terminal reconciliation predecessor CAS replacement failed"
                        )
                final_observation = _bind_preview(
                    _preview_state(key, ignore_lease_owner=operation_owner),
                    preview_created_at_unix,
                )
                if final_observation.get("preview_sha256") != preview_sha256:
                    connection.rollback()
                    raise RuntimeError("terminal reconciliation changed before commit")
                connection.commit()
        readback = _record(key)
        if (
            readback is None
            or readback["receipt_sha256"] != receipt["receipt_sha256"]
            or readback["receipt"]["binding_after"]["phase"] != target_phase
        ):
            raise RuntimeError("terminal reconciliation post-state readback failed")
        if receipt.get("merged_terminal_descendant") is not None:
            observed = _snapshot(key)
            if (
                observed["binding_sha256"] != receipt["binding_after_sha256"]
                or observed["retention_sha256"] != receipt["retention_after_sha256"]
            ):
                raise RuntimeError("merged terminal descendant identity readback failed")
        audit = {
            "timestamp_unix": applied_at,
            "operation": "checkout-binding-terminal-reconciliation",
            "checkout_key": key,
            "owner_id": owner,
            "source_kind": planned["source_evidence"]["kind"],
            "source_evidence_sha256": planned["source_evidence"]["evidence_sha256"],
            "preview_sha256": preview_sha256,
            "receipt_sha256": receipt["receipt_sha256"],
            "resource_keys": resource_keys,
            "review_evidence_manifest_sha256": (
                checkout_observation.get("review_evidence", {}).get("manifest_sha256")
                if isinstance(checkout_observation.get("review_evidence"), dict)
                else None
            ),
        }
        checkouts.base._append_audit(audit)
        result = {
            "schema_version": SCHEMA_VERSION,
            "kind": "checkout_terminal_reconciliation_result",
            "status": "applied",
            "idempotent_replay": False,
            "receipt": receipt,
            "audit": audit,
            "lease": lease,
        }
    finally:
        lease_release = checkouts.resources.release_resources(operation_owner, resource_keys)
    if result is None:
        raise RuntimeError("terminal reconciliation produced no result")
    result["lease_release"] = lease_release
    return result
