from __future__ import annotations

import hashlib
import re
from pathlib import Path


GITHUB_PR_DIFF_IDENTITY_CANONICALIZATION = "github-index-oid-prefix-7+hunk-context-strip-v2"
GITHUB_PR_DIFF_IDENTITY_PREVIOUS_CANONICALIZATION = "github-index-oid-prefix-7-v1"

_INDEX_LINE_RE = re.compile(
    rb"(?m)^index (?P<old>[0-9a-f]{7,64})\.\.(?P<new>[0-9a-f]{7,64})(?P<suffix> [0-7]{6})?(?P<cr>\r?)$"
)
_HUNK_HEADER_RE = re.compile(
    rb"(?m)^(?P<header>@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)(?:[^\r\n]*)?(?P<cr>\r?)$"
)


def _canonicalize_github_pr_diff_identity_v1(diff_bytes: bytes) -> bytes:
    def replace_index_line(match: re.Match[bytes]) -> bytes:
        return b"".join(
            (
                b"index ",
                match.group("old")[:7],
                b"..",
                match.group("new")[:7],
                match.group("suffix") or b"",
                match.group("cr") or b"",
            )
        )

    return _INDEX_LINE_RE.sub(replace_index_line, diff_bytes)


def canonicalize_github_pr_diff_identity_v1(diff_bytes: bytes) -> bytes:
    """Return the immediately preceding canonical diff bytes for transition checks."""
    if not isinstance(diff_bytes, bytes):
        raise TypeError("diff_bytes must be bytes")
    return _canonicalize_github_pr_diff_identity_v1(diff_bytes)


def canonicalize_github_pr_diff_identity(diff_bytes: bytes) -> bytes:
    """Stabilize redundant Git diff metadata without changing patch content.

    GitHub may render the same blob object id with different abbreviation lengths
    and Git renderers may add different optional context labels after a unified
    diff hunk range. Base and head commits are bound separately by the review and
    merge contracts, so seven hexadecimal characters are sufficient for index
    identity and the non-applying hunk label can be omitted. Hunk ranges, patch
    lines and line endings remain byte-significant.
    """
    if not isinstance(diff_bytes, bytes):
        raise TypeError("diff_bytes must be bytes")

    def replace_hunk_header(match: re.Match[bytes]) -> bytes:
        return (match.group("header") or b"") + (match.group("cr") or b"")

    canonical = canonicalize_github_pr_diff_identity_v1(diff_bytes)
    return _HUNK_HEADER_RE.sub(replace_hunk_header, canonical)


def github_pr_diff_identity_sha256(diff_bytes: bytes) -> str:
    return hashlib.sha256(canonicalize_github_pr_diff_identity(diff_bytes)).hexdigest()


def github_pr_diff_identity_sha256_v1(diff_bytes: bytes) -> str:
    """Return the immediately preceding canonical identity for transition checks."""
    return hashlib.sha256(canonicalize_github_pr_diff_identity_v1(diff_bytes)).hexdigest()

# One admission budget across local review, signed diff and atomic merge.
# Commonworld #254: 44,301,723 full-index bytes and 5,141 paths. Acquisition
# is bounded while Git is producing output, never by truncating a completed diff.
LOCAL_PR_DIFF_MAX_BYTES = 64 * 1024 * 1024
LOCAL_PR_MAX_CHANGED_PATHS = 10_000
LOCAL_PR_MAX_CHANGED_PATH_BYTES = 1024 * 1024
LOCAL_PR_MAX_SINGLE_PATH_BYTES = 8 * 1024
GITHUB_PR_FILES_API_LIMIT = 3_000
_LOCAL_DIFF_STDERR_LIMIT = 128 * 1024


class BoundLocalDiffError(RuntimeError):
    """No complete, reproducible local PR diff is available."""


def _bounded_git_capture(
    args: list[str], *, cwd: str, env: dict[str, str],
    stdout_limit: int, timeout: int, filter_attributes: bool = False,
) -> bytes:
    """Collect both pipes below hard byte caps, killing the group on overflow."""
    import os
    import selectors
    import signal
    import subprocess
    import time

    if stdout_limit <= 0 or timeout <= 0:
        raise ValueError("invalid local git output budget")
    proc = subprocess.Popen(
        args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    out, err = bytearray(), bytearray()
    pending_tree = bytearray()
    selector = selectors.DefaultSelector()
    deadline = time.monotonic() + timeout
    reaped = False
    try:
        assert proc.stdout is not None and proc.stderr is not None
        selector.register(proc.stdout, selectors.EVENT_READ, out)
        selector.register(proc.stderr, selectors.EVENT_READ, err)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BoundLocalDiffError("local git command timed out")
            for key, _ in selector.select(timeout=min(0.2, remaining)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                target = key.data
                if not chunk:
                    if filter_attributes and target is out and pending_tree:
                        raise BoundLocalDiffError("HEAD tree listing ends mid-entry")
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                if filter_attributes and target is out:
                    # Never materialize the whole monorepo tree: select only
                    # NUL-delimited attribute records while bytes are produced.
                    pending_tree.extend(chunk)
                    records = pending_tree.split(b"\0")
                    pending_tree = bytearray(records[-1])
                    if len(pending_tree) > 65536:
                        raise BoundLocalDiffError("HEAD tree path exceeds parser budget")
                    for record in records[:-1]:
                        _, separator, name = record.partition(b"\t")
                        if not separator:
                            raise BoundLocalDiffError("malformed HEAD tree entry")
                        if name == b".gitattributes" or name.endswith(b"/.gitattributes"):
                            if len(out) + len(record) + 1 > stdout_limit:
                                raise BoundLocalDiffError("HEAD attributes listing exceeds byte budget")
                            out.extend(record)
                            out.append(0)
                    continue
                limit = stdout_limit if target is out else _LOCAL_DIFF_STDERR_LIMIT
                if len(target) + len(chunk) > limit:
                    raise BoundLocalDiffError("local git output exceeds byte budget")
                target.extend(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BoundLocalDiffError("local git command timed out")
        try:
            rc = proc.wait(timeout=remaining)
            reaped = True
        except subprocess.TimeoutExpired as exc:
            raise BoundLocalDiffError("local git command timed out") from exc
        if rc:
            raise BoundLocalDiffError("local git command failed")
        return bytes(out)
    finally:
        selector.close()
        # Reaping releases the PID/PGID for reuse. Signal only while the
        # child remains unreaped (overflow, timeout or a failed read).
        if not reaped:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()
        proc.wait()


def local_pr_git_environment() -> dict[str, str]:
    """Use one identical, replacement-free Git object environment for PR identity."""
    # Identity-critical Git must not inherit executable/library/config injection.
    # Match merge_guard's fixed minimal environment instead of filtering only GIT_*.
    env = {
        "HOME": str(Path.home()),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_ATTR_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_GRAFT_FILE="/dev/null",
        GIT_TERMINAL_PROMPT="0",
        LC_ALL="C",
    )
    return env


def bound_local_pr_file_records(
    repo: Path, *, base: str, head: str,
) -> tuple[list[dict[str, str]], str]:
    """Read exact no-rename file statuses from immutable, complete Git history."""
    if any(not isinstance(sha, str) or re.fullmatch(r"[a-f0-9]{40}", sha) is None
           for sha in (base, head)):
        raise BoundLocalDiffError("invalid local PR revisions")
    repo = Path(repo).resolve()
    env = local_pr_git_environment()

    def read(*args: str, limit: int = 8192) -> bytes:
        return _bounded_git_capture(
            ["git", "-C", str(repo), "--no-replace-objects", *args],
            cwd=str(repo), env=env, stdout_limit=limit, timeout=60,
        )

    if read("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise BoundLocalDiffError("local PR file evidence requires complete history")
    bases = read("merge-base", "--all", base, head).splitlines()
    if len(bases) != 1 or re.fullmatch(rb"[a-f0-9]{40}", bases[0]) is None:
        raise BoundLocalDiffError("local PR file evidence requires unique merge base")
    merge_base = bases[0].decode("ascii")
    raw = read(
        "diff", "--name-status", "-z", "--no-ext-diff", "--no-textconv",
        "--no-renames", "--ignore-submodules=none", "--no-color",
        merge_base, head, "--", limit=LOCAL_PR_MAX_CHANGED_PATH_BYTES,
    )
    if not raw or not raw.endswith(b"\0"):
        raise BoundLocalDiffError("local PR file evidence incomplete")
    parts = raw[:-1].split(b"\0")
    if len(parts) % 2 or not 1 <= len(parts) // 2 <= LOCAL_PR_MAX_CHANGED_PATHS:
        raise BoundLocalDiffError("local PR file count invalid")
    statuses = {b"A": "added", b"M": "modified", b"D": "removed"}
    records: dict[str, str] = {}
    for status, value in zip(parts[::2], parts[1::2]):
        try:
            path = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BoundLocalDiffError("local PR path is not UTF-8") from exc
        if (
            status not in statuses or not path or path.startswith("/")
            or any(part in {"", ".", ".."} for part in path.split("/"))
            or len(value) > LOCAL_PR_MAX_SINGLE_PATH_BYTES or path in records
        ):
            raise BoundLocalDiffError("local PR file path/status invalid or ambiguous")
        records[path] = statuses[status]
    return [{"path": path, "status": records[path]} for path in sorted(records)], merge_base


def large_pr_file_sample_errors(
    records: list[dict[str, str]], *, changed_files: int, sample: object,
) -> list[str]:
    """Provider count and bounded sample corroborate, never replace, Git objects."""
    errors: list[str] = []
    if type(changed_files) is not int or not 1 <= changed_files <= LOCAL_PR_MAX_CHANGED_PATHS:
        return ["large_pr_count_out_of_bounds"]
    if len(records) != changed_files:
        errors.append("large_pr_changed_file_count_drift")
    if not isinstance(sample, list) or not 1 <= len(sample) <= min(100, changed_files):
        return [*errors, "large_pr_provider_file_sample_missing_or_invalid"]
    local = {item["path"]: item["status"] for item in records}
    provider_status = {"ADDED": "added", "MODIFIED": "modified", "DELETED": "removed"}
    seen: set[str] = set()
    for index, item in enumerate(sample):
        if not isinstance(item, dict):
            errors.append(f"large_pr_provider_file_invalid:{index}")
            continue
        path, change = item.get("path"), item.get("changeType")
        if (
            not isinstance(path, str) or path in seen or path not in local
            or not isinstance(change, str) or change not in provider_status
            or item.get("previousPath") is not None
            or provider_status[change] != local[path]
        ):
            errors.append(f"large_pr_provider_sample_drift:{index}")
            continue
        seen.add(path)
    return errors


def bound_local_pr_git_diff(
    repo: "Path", *, merge_base: str, head: str,
    timeout: int = 90, max_diff_bytes: int = LOCAL_PR_DIFF_MAX_BYTES,
    binary: bool = False,
) -> bytes:
    """Produce a full SHA-bound diff using only HEAD's attribute blobs.

    Binary mode includes the actual Git binary patch for review-input proof.
    The default remains the provider-compatible binary summary.

    Git 2.34 cannot select the attribute source by SHA. Use an isolated
    worktree with only HEAD's tracked .gitattributes, an empty temporary
    index, and disabled system/global attributes. No PR code is checked out.
    """
    import tempfile
    import time

    if (
        not isinstance(merge_base, str)
        or not isinstance(head, str)
        or re.fullmatch(r"[0-9a-f]{40}", merge_base) is None
        or re.fullmatch(r"[0-9a-f]{40}", head) is None
        or max_diff_bytes <= 0 or max_diff_bytes > LOCAL_PR_DIFF_MAX_BYTES
        or type(binary) is not bool
    ):
        raise BoundLocalDiffError("invalid local PR revision or byte budget")
    repo = Path(repo).resolve()
    env = local_pr_git_environment()
    deadline = time.monotonic() + timeout

    def remaining_timeout() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BoundLocalDiffError("local PR diff aggregate deadline exceeded")
        return remaining

    def read_git(*args: str, limit: int = 8192, filter_attributes: bool = False) -> bytes:
        return _bounded_git_capture(
            ["git", "-C", str(repo), "-c", "core.pager=cat", *args],
            cwd=str(repo), env=env, timeout=remaining_timeout(), stdout_limit=limit,
            filter_attributes=filter_attributes,
        )

    gitdir = Path(read_git("rev-parse", "--absolute-git-dir").decode().strip())
    common = Path(read_git("rev-parse", "--git-common-dir").decode().strip())
    if not common.is_absolute():
        common = repo / common
    # git info/attributes outranks even a pinned HEAD .gitattributes.
    for root in (gitdir, common):
        info_attrs = root / "info" / "attributes"
        if info_attrs.exists() or info_attrs.is_symlink():
            raise BoundLocalDiffError("non-revision-bound info/attributes is present")
    tree = read_git(
        "ls-tree", "-r", "-z", "--full-tree", head,
        limit=2 * 1024 * 1024, filter_attributes=True,
    )
    blobs: list[tuple[str, str]] = []
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        meta, tab, name = entry.partition(b"\t")
        if not tab:
            raise BoundLocalDiffError("invalid HEAD tree entry")
        if name != b".gitattributes" and not name.endswith(b"/.gitattributes"):
            continue
        try:
            path = name.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BoundLocalDiffError("invalid attribute path") from exc
        if any(p in ("", ".", "..", ".git") for p in path.split("/")):
            raise BoundLocalDiffError("unsafe attribute path")
        fields = meta.split(b" ")
        if (len(fields) != 3 or fields[0] not in (b"100644", b"100755")
            or fields[1] != b"blob"
            or re.fullmatch(rb"[0-9a-f]{40,64}", fields[2]) is None):
            raise BoundLocalDiffError("HEAD attribute is not a regular blob")
        blobs.append((path, fields[2].decode("ascii")))
        if len(blobs) > 256:
            raise BoundLocalDiffError("too many HEAD attribute files")
    with tempfile.TemporaryDirectory(prefix="grabowski-pr-diff-") as temp:
        scratch = Path(temp)
        root = scratch / "worktree"
        root.mkdir()
        total = 0
        for relative, oid in blobs:
            remaining = 4 * 1024 * 1024 - total
            if remaining <= 0:
                raise BoundLocalDiffError("HEAD attributes exceed byte budget")
            blob = read_git("cat-file", "blob", oid, limit=remaining)
            total += len(blob)
            dest = root.joinpath(*relative.split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
        # An ephemeral bare Git directory loads objects via alternates, but
        # never inherits the checkout's .git/config diff-formatting settings.
        snapshot = scratch / "snapshot.git"
        empty_template = scratch / "empty-template"
        empty_template.mkdir()
        _bounded_git_capture(
            ["git", "init", "-q", "--bare", f"--template={empty_template}", str(snapshot)],
            cwd=str(scratch), env=env, timeout=remaining_timeout(), stdout_limit=8192,
        )
        object_dir = (common / "objects").resolve(strict=True)
        if not object_dir.is_dir():
            raise BoundLocalDiffError("missing common Git object directory")
        (snapshot / "objects" / "info" / "alternates").write_text(
            str(object_dir) + "\n", encoding="utf-8"
        )
        isolated = dict(env)
        isolated.update(GIT_DIR=str(snapshot), GIT_WORK_TREE=str(root),
                        GIT_INDEX_FILE=str(scratch / "empty-index"))
        flags = ["git", "-c", "core.pager=cat", "-c",
                 "core.attributesFile=/dev/null", "-c", "diff.external=",
                 "-c", "diff.trustExitCode=false"]
        _bounded_git_capture([*flags, "read-tree", "--empty"], cwd=str(root),
                             env=isolated, timeout=remaining_timeout(), stdout_limit=8192)
        return _bounded_git_capture(
            [*flags, "diff", "--no-ext-diff", "--no-textconv",
             "--no-renames", "--ignore-submodules=none", "--no-color",
             *(["--binary"] if binary else []), merge_base, head, "--"],
            cwd=str(root), env=isolated, timeout=remaining_timeout(), stdout_limit=max_diff_bytes,
        )