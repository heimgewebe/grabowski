"""Fail-closed verification of server-executed self-review phase receipts.

This verifier is intentionally NOT a review producer.  A caller's report, even
if internally hashed, is never sufficient evidence that a phase was executed.
Only a trusted server issuer may sign phase receipts after observing a frozen,
read-only job and its task lifecycle/output evidence.

The signing principal is controlled by an operating-system trust root, not by
the PR under review.  Missing deployment of that trust root is a hard BLOCK.
"""
from __future__ import annotations

import hashlib
import ctypes
import base64
import binascii
from contextvars import ContextVar
from functools import wraps
from datetime import datetime, timezone
import fcntl
import json
import os
import pwd
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable

from grabowski_pr_diff import (
    LOCAL_PR_DIFF_MAX_BYTES, LOCAL_PR_MAX_CHANGED_PATHS, _bounded_git_capture,
    BoundLocalDiffError,
)

KIND = "grabowski_server_self_review_pass"
PRODUCER = "grabowski-self-review-runner"
PRINCIPAL = "grabowski-review-gate@heimgewebe"
NAMESPACE = "self-review-phase@grabowski.heimgewebe"
REQUIRED_AXES = (
    "contracts_correctness",
    "regression_compatibility",
    "tests_negative_cases",
    "security_authority_concurrency",
    "adversarial_countercheck",
)
RECEIPT_ROOT = Path.home() / ".local/state/grabowski/self-review-executions"
CAPTURE_ROOT = Path.home() / ".local/state/grabowski/task-output"
SIGNING_KEY = Path.home() / ".config/grabowski/self-review-phase-ed25519"
OUTCOME_ROOT = Path(os.environ.get("GRABOWSKI_TASK_DB", str(Path.home() / ".local/state/grabowski/tasks.sqlite3"))).expanduser().with_suffix(".outcomes")
# Nix store contains the already-reviewed, root-owned public signer allowlist.
# Never use a trust anchor from the candidate PR checkout.
_MODULE_PATH = Path(__file__).resolve()
_NIX_PREFIX = _MODULE_PATH.parents[3] if len(_MODULE_PATH.parents) > 3 else Path("/")
TRUSTED_SIGNERS = (
    _NIX_PREFIX / "share/grabowski/config/self-review-allowed-signers"
    if _NIX_PREFIX.is_relative_to(Path("/nix/store"))
    else Path("/nonexistent-grabowski-self-review-trust-root")
)
SHA40 = re.compile(r"[a-f0-9]{40}\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
ID = re.compile(r"[a-f0-9]{32}\Z")
REF = re.compile(r"(?P<path>[A-Za-z0-9_.@+/\[\]-]+)(?::(?P<source_revision>[a-f0-9]{40}))?:L(?P<start>[1-9][0-9]{0,6})(?:-L(?P<end>[1-9][0-9]{0,6}))?\Z")
FIRST_PARTY_ALLOWED_REPO = re.compile(
    r"(?:heimgewebe/[A-Za-z0-9_.-]+|alexdermohr/(?:kleinanzeiger|machtverflechtungen|magic|geistreiche|commonthing)|(?:Hall-of-Memory|hall-of-memory)/memoraevents)\Z"
)
# Previously authorized repositories remain in the authenticated review history.
# Admission of NEW sessions still uses FIRST_PARTY_ALLOWED_REPO. A historical
# signed session from another well-formed ASCII GitHub repo cannot invalidate
# every current PR review merely because the current allowlist has changed.
FIRST_PARTY_SIGNED_HISTORY_REPO = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+\Z"
)
MAX_RECEIPT = 16384
MAX_RECORD_SIGNATURE = 16384
SIGNED_RECORD_ENVELOPE_KIND = "grabowski_signed_record_envelope_v1"
# Five substantial, independently signed axes plus a frozen Writer/Test origin
# can exceed the ordinary single-record limit without adding untrusted data.
MAX_CANDIDATE_FINALIZED_RECEIPT = 32768
MAX_OUTPUT = 1024 * 1024
MAX_SOURCE_BLOB = 2 * 1024 * 1024
MAX_REFERENCES = 64
PHASE_OBSERVATION_PREFIX = b"grabowski-phase-source-inspection-v1:"
FIRST_PARTY_REVIEW_ROOT = (
    Path.home() / ".local/state/grabowski/first-party-self-reviews"
)
FIRST_PARTY_SESSION_TTL_SECONDS = 24 * 60 * 60
FIRST_PARTY_MAX_DIFF_BYTES = LOCAL_PR_DIFF_MAX_BYTES
FIRST_PARTY_MAX_CHANGED_PATHS = LOCAL_PR_MAX_CHANGED_PATHS
# Signed session inventories and exact axis read sets use bounded larger records.
FIRST_PARTY_MAX_SESSION_BYTES = 512 * 1024
# Axes bind the exact authenticated read-ID snapshot. Large reviews need a
# bounded record budget distinct from ordinary receipts; the format is unchanged.
FIRST_PARTY_MAX_AXIS_BYTES = FIRST_PARTY_MAX_SESSION_BYTES
# Valid signed diffs contain generated JSON/JS lines larger than 256 KiB.
# Bound one read below the 1 MiB response ceiling; retain the strict
# 1000-line range limit, exact-byte signed receipts and full-diff coverage.
FIRST_PARTY_MAX_READ_BYTES = 768 * 1024
FIRST_PARTY_MAX_READ_LINES = 1000
FIRST_PARTY_SESSION_KIND = "grabowski_first_party_semantic_review_session_v1"
FIRST_PARTY_READ_KIND = "grabowski_first_party_semantic_source_read_v1"
FIRST_PARTY_AXIS_KIND = "grabowski_first_party_semantic_axis_review_v1"
FIRST_PARTY_ISSUER_KIND = "grabowski_authenticated_mcp_controller_v1"
FIRST_PARTY_AUDIT_ORIGIN = "first_party_authenticated_controller_v1"
FIRST_PARTY_TOOL_START = "grabowski_self_review_session_start"
FIRST_PARTY_TOOL_READ = "grabowski_self_review_source_read"
FIRST_PARTY_TOOL_SUBMIT = "grabowski_self_review_axis_submit"
FIRST_PARTY_CONNECTOR_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
FIRST_PARTY_READ_ID_RE = re.compile(r"[a-f0-9]{32}\Z")


class ReviewExecutionRejected(ValueError):
    pass


# Bound the complete MCP response, including JSON escaping, before a signed
# read is persisted.  FastMCP otherwise serializes a dict twice (content and
# structuredContent); the typed result below keeps one canonical source copy.
FIRST_PARTY_MCP_ENVELOPE_RESERVE_BYTES = 4096


FIRST_PARTY_MCP_BRIEF_TEXT = (
    "Signed source read recorded; exact bytes are in structuredContent.content."
)


def first_party_source_read_wire_budget_validate(payload: dict[str, Any]) -> None:
    # Match the typed single-copy CallToolResult wire envelope without importing
    # the MCP SDK into the signing/trust-root process. Some recovery paths run
    # this verifier with a deliberately stubbed MCP transport.
    envelope = {
        "content": [{"type": "text", "text": FIRST_PARTY_MCP_BRIEF_TEXT}],
        "structuredContent": payload,
        "isError": False,
    }
    serialized_bytes = len(json.dumps(
        envelope, ensure_ascii=False, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8"))
    if serialized_bytes + FIRST_PARTY_MCP_ENVELOPE_RESERVE_BYTES > MAX_OUTPUT:
        raise ReviewExecutionRejected("first-party signed source read transport budget exceeded")


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _private_dir(path: Path) -> int:
    # No attacker-controlled symlink or permission-widened parent is admitted.
    before = path.lstat()
    if (
        not stat.S_ISDIR(before.st_mode)
        or before.st_uid != os.getuid()
        or stat.S_IMODE(before.st_mode) & 0o077
    ):
        raise ReviewExecutionRejected("private execution directory authority invalid")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    current = os.fstat(fd)
    if (before.st_dev, before.st_ino) != (current.st_dev, current.st_ino):
        os.close(fd)
        raise ReviewExecutionRejected("private execution directory identity changed")
    return fd


def _private_read(fd: int, name: str, *, limit: int, allow_empty: bool = False) -> bytes:
    if "/" in name or name in {".", ".."} or len(name) > 100:
        raise ReviewExecutionRejected("private execution path invalid")
    item = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        st = os.fstat(item)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.getuid()
            or st.st_nlink != 1
            or stat.S_IMODE(st.st_mode) & 0o077
            or (st.st_size == 0 and not allow_empty) or st.st_size > limit
        ):
            raise ReviewExecutionRejected("private execution record identity invalid")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(item, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) != st.st_size or len(data) > limit:
            raise ReviewExecutionRejected("private execution record changed during read")
        end = os.fstat(item)
        if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) != (
            end.st_dev, end.st_ino, end.st_size, end.st_mtime_ns,
        ):
            raise ReviewExecutionRejected("private execution record drifted")
        return bytes(data)
    finally:
        os.close(item)


def _json_record(data: bytes) -> dict[str, Any]:
    try:
        decoded = json.loads(data)
        if not isinstance(decoded, dict) or _canonical(decoded) != data:
            raise ReviewExecutionRejected("execution record is not canonical JSON")
        return decoded
    except (ValueError, UnicodeError, TypeError) as exc:
        raise ReviewExecutionRejected("execution record JSON invalid") from exc


def _allowed_signers(path: Path, *, root_owned: bool) -> Path:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size < 1:
        raise ReviewExecutionRejected("trusted signer allowlist unavailable")
    if root_owned and (st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o022):
        raise ReviewExecutionRejected("trusted signer allowlist not root-protected")
    if not root_owned and stat.S_IMODE(st.st_mode) & 0o022:
        raise ReviewExecutionRejected("trusted signer allowlist writable by others")
    return path


def _trusted_root_owner(uid: int) -> bool:
    """Recognize host-root files mapped to overflow UID in a nested userns.

    Ordinary host callers must see uid=0. In a bubblewrap user namespace the
    outer root can be unmapped and appears as 65534; only accept that owner
    if /proc/self/uid_map proves uid 0 is unmapped and our UID is mapped.
    """
    if uid == 0:
        return True
    if uid != 65534:
        return False
    try:
        rows = [
            tuple(int(value) for value in line.split())
            for line in Path("/proc/self/uid_map").read_text(encoding="ascii").splitlines()
        ]
    except (OSError, ValueError, UnicodeError):
        return False
    if not rows or any(len(row) != 3 or row[2] <= 0 for row in rows):
        return False
    return (
        not any(inside <= 0 < inside + count for inside, _, count in rows)
        and any(inside <= os.getuid() < inside + count for inside, _, count in rows)
    )


def _trusted_ssh_keygen() -> str:
    """Never let user-controlled PATH choose the signature verification binary.

    NixOS and conventional Linux runners expose OpenSSH through known,
    root-managed locations. A missing or replaced binary rejects the review;
    the caller cannot supply a custom verifier.
    """
    for candidate in (
        Path("/run/current-system/sw/bin/ssh-keygen"),
        Path("/usr/bin/ssh-keygen"),
    ):
        try:
            original = candidate.lstat()
        except FileNotFoundError:
            continue
        try:
            real = candidate.resolve(strict=True)
            final = real.stat()
            parent = candidate.parent.stat()
        except OSError as exc:
            raise ReviewExecutionRejected("trusted OpenSSH path unavailable") from exc
        if (
            not _trusted_root_owner(original.st_uid)
            or not (stat.S_ISREG(original.st_mode) or stat.S_ISLNK(original.st_mode))
            or not _trusted_root_owner(parent.st_uid)
            or stat.S_IMODE(parent.st_mode) & 0o022
            or not stat.S_ISREG(final.st_mode)
            or not _trusted_root_owner(final.st_uid)
            or stat.S_IMODE(final.st_mode) & 0o022
            or not final.st_mode & stat.S_IXUSR
            or not (
                real.is_relative_to(Path("/nix/store"))
                or real == Path("/usr/bin/ssh-keygen")
            )
        ):
            raise ReviewExecutionRejected("trusted OpenSSH binary authority invalid")
        return str(real)
    raise ReviewExecutionRejected("trusted OpenSSH signature verifier missing")


# One synchronous verification decision may revisit the same signed records.
# Only successful cryptographic checks are shared; all record/coverage/REJECT
# checks and trust-path admission still execute on every read.
_signature_decision: ContextVar[set[tuple[Any, ...]] | None] = ContextVar(
    "self_review_signature_decision", default=None,
)


def _scoped_signature_verification(function: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(function)
    def scoped(*args: Any, **kwargs: Any) -> Any:
        if _signature_decision.get() is not None:
            return function(*args, **kwargs)
        token = _signature_decision.set(set())
        try:
            return function(*args, **kwargs)
        finally:
            _signature_decision.reset(token)
    return scoped


def _signature_file_identity(st: os.stat_result) -> tuple[int, ...]:
    return (
        st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid,
        st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
    )


def _cacheable_signers(path: Path) -> tuple[bytes, tuple[int, ...]] | None:
    """Snapshot only timeless plain Ed25519 signer rules.

    Certificate authorities, validity windows and unfamiliar options retain
    the existing fresh verifier path. No new trust authority is introduced.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
            or stat.S_IMODE(st.st_mode) & 0o022 or not 0 < st.st_size <= 65536
        ):
            return None
        raw = bytearray()
        while len(raw) <= st.st_size:
            chunk = os.read(fd, st.st_size + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        identity = _signature_file_identity(st)
        if (
            len(raw) != st.st_size
            or identity != _signature_file_identity(os.fstat(fd))
            or identity != _signature_file_identity(path.lstat())
        ):
            raise ReviewExecutionRejected("signer allowlist changed during verification")
    finally:
        os.close(fd)
    data = bytes(raw)
    rule = (
        re.escape(PRINCIPAL.encode("ascii"))
        + rb'[ \t]+(?:namespaces="' + re.escape(NAMESPACE.encode("ascii"))
        + rb'"[ \t]+)?ssh-ed25519[ \t]+[A-Za-z0-9+/]+={0,2}(?:[ \t]+[^\r\n]*)?'
    )
    lines = [line.strip() for line in data.splitlines() if line.strip() and not line.lstrip().startswith(b"#")]
    if not lines or any(re.fullmatch(rule, line) is None for line in lines):
        return None
    return data, identity


def _plain_ed25519_sshsig(signature: bytes) -> bool:
    # SSHSIG v1 wire header followed by the 51-byte plain Ed25519 public
    # key blob. Certificate public keys must always use the fresh path.
    lines = signature.splitlines()
    if len(lines) < 3 or lines[-1] != b"-----END SSH SIGNATURE-----":
        return False
    try:
        raw = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except (ValueError, binascii.Error):
        return False
    prefix = b"SSHSIG\x00\x00\x00\x01\x00\x00\x003\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 "
    return raw.startswith(prefix) and len(raw) >= len(prefix) + 32


def _check_signature(material: bytes, signature: bytes, signers: Path) -> None:
    # Pass the already-validated pinned bytes through an inherited private FD:
    # ssh-keygen never reopens an attacker-changeable signature pathname.
    if not signature.startswith(b"-----BEGIN SSH SIGNATURE-----\n"):
        raise ReviewExecutionRejected("self-review signature format invalid")
    if not hasattr(os, "memfd_create"):
        raise ReviewExecutionRejected("immutable signature descriptor unavailable")
    verifier = _trusted_ssh_keygen()
    cache = _signature_decision.get()
    key = None
    snapshot = None
    verifier_identity = None
    if cache is not None and _plain_ed25519_sshsig(signature):
        snapshot = _cacheable_signers(signers)
        if snapshot is not None:
            raw, identity = snapshot
            verifier_identity = _signature_file_identity(Path(verifier).stat())
            key = (
                hashlib.sha256(material).digest(), hashlib.sha256(signature).digest(),
                str(signers), hashlib.sha256(raw).digest(), identity,
                verifier, verifier_identity, PRINCIPAL, NAMESPACE,
            )
            if key in cache:
                return
    fd = os.memfd_create("grabowski-selfreview-sig", flags=0)
    trust_fd = None
    try:
        os.write(fd, signature)
        os.lseek(fd, 0, os.SEEK_SET)
        trust_arg = str(signers)
        pass_fds = (fd,)
        if snapshot is not None:
            # Verify against the exact allowlist bytes used for this key, not
            # a pathname that can be rebound between fingerprint and verify.
            trust_fd = os.memfd_create("grabowski-selfreview-signers", flags=0)
            with os.fdopen(os.dup(trust_fd), "wb") as stream:
                stream.write(snapshot[0])
            os.lseek(trust_fd, 0, os.SEEK_SET)
            trust_arg = f"/proc/self/fd/{trust_fd}"
            pass_fds = (fd, trust_fd)
        try:
            result = subprocess.run(
                [
                    verifier, "-Y", "verify", "-f", trust_arg,
                    "-I", PRINCIPAL, "-n", NAMESPACE,
                    "-s", f"/proc/self/fd/{fd}",
                ],
                input=material, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=pass_fds, timeout=10, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReviewExecutionRejected("self-review signature verifier unavailable") from exc
        if result.returncode != 0:
            raise ReviewExecutionRejected("self-review signature not authentic")
        if key is not None and cache is not None:
            if (
                snapshot != _cacheable_signers(signers)
                or verifier != _trusted_ssh_keygen()
                or verifier_identity != _signature_file_identity(Path(verifier).stat())
            ):
                raise ReviewExecutionRejected("signature trust binding changed during verification")
            cache.add(key)
    finally:
        if trust_fd is not None:
            os.close(trust_fd)
        os.close(fd)


# A method is defined by an immutable entrypoint/argv shape, not by
# a caller's prose description or a freely selected task id.
METHOD_TEST_SUITE = {
    "contracts_correctness": "test_review_evidence_schemas.py",
    "regression_compatibility": "test_pr_review_gate_external.py",
    "tests_negative_cases": "test_self_review_execution.py",
    "security_authority_concurrency": "test_self_review_producer.py",
    "adversarial_countercheck": "test_pr_review_gate_recovery_risk_paths.py",
    "additional_adversarial_probe": "test_release_admission.py",
}
def _sandbox_bwrap_flags(worktree: str) -> list[str]:
    """Minimal review mount namespace: PR tests cannot read operator secrets.

    Bind only immutable Nix executables, system identity, the managed Git object
    store and the exact candidate checkout. Never bind /, /home or /run/user.
    An empty environment prevents secret-bearing parent variables leaking too.
    """
    candidate = Path(worktree)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise ReviewExecutionRejected("review sandbox checkout path invalid")
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if not home.is_absolute() or home == Path("/") or home == Path("/tmp"):
        raise ReviewExecutionRejected("review sandbox account home invalid")
    repos = home / "repos"
    git_dir = repos / "grabowski" / ".git"
    return [
        "--die-with-parent", "--unshare-user", "--unshare-pid", "--unshare-net",
        "--tmpfs", "/",
        "--dir", "/nix", "--ro-bind", "/nix/store", "/nix/store",
        "--dir", "/run", "--dir", "/run/current-system",
        "--ro-bind", "/run/current-system/sw", "/run/current-system/sw",
        "--dir", "/etc", "--ro-bind", "/etc/passwd", "/etc/passwd",
        "--ro-bind", "/etc/group", "/etc/group",
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
        "--dir", "/home", "--dir", str(home),
        "--dir", str(repos), "--dir", str(repos / "grabowski"),
        "--ro-bind", str(git_dir), str(git_dir),
        "--dir", str(repos / ".grabowski-worktrees"),
        "--ro-bind", worktree, worktree,
        "--clearenv", "--setenv", "HOME", "/tmp",
        "--setenv", "PATH", "/run/current-system/sw/bin",
        "--setenv", "LANG", "C.UTF-8",
        "--chdir", worktree,
    ]
_BWRAP_NIX = re.compile(r"/nix/store/[0-9a-z]{32}-bubblewrap-[^/]+/bin/bwrap\Z")
_PYTHON_NIX = re.compile(r"/nix/store/[0-9a-z]{32}-grabowski-operator-[^/]+/bin/python3\Z")


def trusted_phase_source(
    binding: dict[str, Any], axis: str, worktree: str,
) -> str:
    """Immutable inline worker: reject source drift, read full Git delta, run fixed method.

    The binding is embedded in the actual systemd argv; merely changing a
    signed audit field cannot reuse an earlier successful task for another PR,
    base, head, diff, release, or batch.
    """
    suite = METHOD_TEST_SUITE.get(axis)
    if suite is None or not isinstance(binding, dict):
        raise ReviewExecutionRejected("review method or source binding invalid")
    if (
        not isinstance(worktree, str) or not worktree.startswith("/")
        or ".." in Path(worktree).parts
    ):
        raise ReviewExecutionRejected("review checkout binding invalid")
    literal = json.dumps(_canonical(binding).decode("utf-8"))
    root = json.dumps(worktree)
    selected = json.dumps(suite)
    return (
        "import hashlib,json,os,subprocess,sys,selectors,signal,time,types\n"
        f"binding=json.loads({literal})\n"
        f"repo={root}\n"
        f"suite={selected}\n"
        "def bounded(argv,limit,timeout):\n"
        "    env=os.environ.copy();env['GIT_OPTIONAL_LOCKS']='0'\n"
        "    child=subprocess.Popen(argv,cwd=repo,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=env,start_new_session=True)\n"
        "    chunks=[];size=0;deadline=time.monotonic()+timeout\n"
        "    selector=selectors.DefaultSelector()\n"
        "    try:\n"
        "        selector.register(child.stdout,selectors.EVENT_READ)\n"
        "        while True:\n"
        "            remaining=deadline-time.monotonic()\n"
        "            if remaining<=0 or not selector.select(remaining):\n"
        "                raise TimeoutError('review subprocess deadline')\n"
        "            chunk=os.read(child.stdout.fileno(),65536)\n"
        "            if not chunk:break\n"
        "            size+=len(chunk)\n"
        "            if size>limit:raise ValueError('review command output over budget')\n"
        "            chunks.append(chunk)\n"
        "        status=child.wait(timeout=max(0.1,deadline-time.monotonic()))\n"
        "        return types.SimpleNamespace(stdout=b''.join(chunks),stderr=b'',returncode=status)\n"
        "    except (TimeoutError,ValueError,subprocess.TimeoutExpired):\n"
        "        try:os.killpg(child.pid,signal.SIGKILL)\n"
        "        except ProcessLookupError:pass\n"
        "        child.wait()\n"
        "        sys.exit(98)\n"
        "    finally:\n"
        "        selector.close();child.stdout.close()\n"
        "def run(*args,limit=2097152):\n"
        "    return bounded(['git','--no-replace-objects','-C',repo,*args],limit,60)\n"
        "head=run('rev-parse','HEAD')\n"
        "if head.returncode or head.stdout.strip().decode()!=binding['head_sha']:"
        "sys.exit(81)\n"
        "clean=run('status','--porcelain','--untracked-files=normal')\n"
        "if clean.returncode or clean.stdout:sys.exit(82)\n"
        "base=run('cat-file','-t',binding['base_sha'])\n"
        "if base.returncode or base.stdout.strip()!=b'commit':sys.exit(83)\n"
        "delta=run('diff','--no-ext-diff','--no-textconv','--no-renames',"
        "'--ignore-submodules=none','--raw','--abbrev=40','-z',binding['base_sha'],"
        "binding['head_sha'],'--')\n"
        "if delta.returncode or len(delta.stdout)>1048576:sys.exit(84)\n"
        "sys.stdout.buffer.write(b'source_raw_diff_sha256:'+hashlib.sha256(delta.stdout).hexdigest().encode()+b'\\n')\n"
        "probe=bounded([sys.executable,'-B','-m','unittest','discover','-s','tests','-p',suite,'-q'],1048576,240)\n"
        "sys.stdout.buffer.write(probe.stdout)\n"
        "import ast,re\n"
        f"axis={json.dumps(axis)}\n"
        "if probe.returncode:sys.exit(probe.returncode)\n"
        "# Inspect precisely the raw bytes whose SHA-256 is bound to this task.\n"
        "# Re-running a different diff command could silently omit raw changed paths.\n"
        "fields=delta.stdout.split(b'\\x00')\n"
        "if len(fields)<3 or fields[-1]!=b'':sys.exit(85)\n"
        "fields=fields[:-1]\n"
        "if len(fields)%2:sys.exit(85)\n"
        "changed=[];seen_changed=set()\n"
        "for pos in range(0,len(fields),2):\n"
        "    header=fields[pos]\n"
        "    if not header.startswith(b':'):sys.exit(85)\n"
        "    parts=header[1:].split(b' ')\n"
        "    if len(parts)!=5:sys.exit(85)\n"
        "    old_mode,new_mode,old_sha,new_sha,raw_status=parts\n"
        "    if not all(re.fullmatch(rb'[0-9a-f]{40}',oid) for oid in (old_sha,new_sha)):sys.exit(85)\n"
        "    try:status=raw_status.decode('ascii');path=fields[pos+1].decode('utf-8')\n"
        "    except UnicodeError:sys.exit(85)\n"
        "    if status not in ('A','D','M','T') or not re.fullmatch(r'[A-Za-z0-9_.@+/\\[\\]-]{1,512}',path) or '..' in path.split('/') or path in seen_changed:sys.exit(87)\n"
        "    if (status=='A' and old_mode!=b'000000') or (status=='D' and new_mode!=b'000000') or (status in ('M','T') and (old_mode==b'000000' or new_mode==b'000000')):sys.exit(87)\n"
        "    changed.append((status,path));seen_changed.add(path)\n"
        "if not changed or len(changed)>256:sys.exit(86)\n"
        "def blob_at(revision,path):\n"
        "    tree=run('ls-tree','-z',revision,'--',path,limit=4096)\n"
        "    if tree.returncode or tree.stdout.count(b'\\x00')!=1 or not tree.stdout.endswith(b'\\x00'):sys.exit(94)\n"
        "    try:\n"
        "        metadata,name=tree.stdout[:-1].split(b'\\t',1)\n"
        "        mode,kind,sha=metadata.split()\n"
        "        if name.decode('utf-8')!=path or mode not in (b'100644',b'100755') or kind!=b'blob' or len(sha)!=40:sys.exit(95)\n"
        "    except (ValueError,UnicodeError):sys.exit(95)\n"
        "    blob=run('show',revision+':'+path,limit=2097152)\n"
        "    if blob.returncode or b'\\x00' in blob.stdout:sys.exit(92)\n"
        "    try:return blob.stdout.decode('utf-8')\n"
        "    except UnicodeError:sys.exit(93)\n"
        "paths=[];refs=[];ast_stmts=0;defined_symbols=0;json_docs=0\n"
        "for status,path in changed:\n"
        "    sides=([binding['head_sha']] if status=='A' else [binding['base_sha']] if status=='D' else [binding['base_sha'],binding['head_sha']])\n"
        "    for revision in sides:\n"
        "        content=blob_at(revision,path)\n"
        "    if path.endswith('.py'):\n"
        "        try:tree=ast.parse(content,filename=path)\n"
        "        except SyntaxError:sys.exit(88)\n"
        "        ast_stmts+=sum(isinstance(n,ast.stmt) for n in ast.walk(tree))\n"
        "        defined_symbols+=sum(isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) for n in ast.walk(tree))\n"
        "    elif path.endswith('.json'):\n"
        "        try:json.loads(content)\n"
        "        except ValueError:sys.exit(89)\n"
        "        json_docs+=1\n"
        "    pathlines=content.splitlines()\n"
        "    nonempty=next((i for i,line in enumerate(pathlines,1) if line.strip()),None)\n"
        "    if nonempty is not None:\n"
        "        revision_suffix=(':'+binding['base_sha']) if status=='D' else ''\n"
        "        refs.append(path+revision_suffix+':L'+str(nonempty))\n"
        "    paths.append(path)\n"
        "if len(paths)!=len(changed) or not refs:sys.exit(90)\n"
        "axes=['contracts_correctness','regression_compatibility','tests_negative_cases','security_authority_concurrency','adversarial_countercheck','additional_adversarial_probe']\n"
        "focus={'contracts_correctness':'interface and contract','regression_compatibility':'compatibility regression','tests_negative_cases':'negative and failure-path','security_authority_concurrency':'security authority and concurrency','adversarial_countercheck':'adversarial countercheck','additional_adversarial_probe':'additional threat probe'}[axis]\n"
        "source_digest=hashlib.sha256(delta.stdout).hexdigest()\n"
        "label=refs[axes.index(axis)%len(refs)]\n"
        "summary=('Server-executed read-only '+focus+' source inspection at exact head '+binding['head_sha'][:12]+' and raw delta '+source_digest[:12]+': '+str(len(changed))+' changed Git paths, '+str(len(paths))+' inspected text paths, '+str(ast_stmts)+' parsed Python statement nodes, '+str(defined_symbols)+' defined symbols, and '+str(json_docs)+' parsed JSON contracts; distinct fixed unittest suite '+suite+' succeeded. Static inspections do not rule out all semantic bugs.')\n"
        "measurement={'changed_paths':len(changed),'inspected_paths':len(paths),'python_statements':ast_stmts,'defined_symbols':defined_symbols,'json_contracts':json_docs}\n"
        "report={'schema_version':1,'kind':'grabowski_trusted_source_inspection_v1','axis':axis,'binding_sha256':hashlib.sha256(json.dumps(binding,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest(),'source_raw_diff_sha256':source_digest,'method_kind':'deterministic-source-inspection-and-isolated-tests','summary':summary,'evidence_refs':[label],'material_findings':0,'measurements':measurement}\n"
        "sys.stdout.buffer.write(b'\\n'+b'grabowski-phase-source-inspection-v1:'+json.dumps(report,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()+b'\\n')\n"
    )




def observed_phase_report(
    output: bytes, *, binding: dict[str, Any], axis: str,
) -> dict[str, Any]:
    """Recover the report emitted by the trusted *outer* worker, not its test child.

    The fixed worker appends exactly one canonical marker after successful
    tests and the source inspection. The caller cannot provide a replacement
    summary and have the issuer silently sign that prose.
    """
    if not isinstance(output, bytes) or len(output) > MAX_OUTPUT:
        raise ReviewExecutionRejected("semantic task output invalid")
    needle = b"\n" + PHASE_OBSERVATION_PREFIX
    at = output.rfind(needle)
    if at < 0 or not output.endswith(b"\n"):
        raise ReviewExecutionRejected("server-observed source review report absent")
    data = output[at + len(needle): -1]
    if not data or len(data) > 16384 or b"\n" in data:
        raise ReviewExecutionRejected("server-observed source review report malformed")
    try:
        decoded = json.loads(data)
    except (ValueError, UnicodeError) as exc:
        raise ReviewExecutionRejected("server-observed source review report invalid") from exc
    if not isinstance(decoded, dict) or _canonical(decoded) != data:
        raise ReviewExecutionRejected("server-observed source review report not canonical")
    exact = {
        "schema_version", "kind", "axis", "binding_sha256",
        "source_raw_diff_sha256", "method_kind", "summary",
        "evidence_refs", "material_findings", "measurements",
    }
    if (
        set(decoded) != exact
        or decoded["schema_version"] != 1
        or decoded["kind"] != "grabowski_trusted_source_inspection_v1"
        or decoded["axis"] != axis
        or decoded["binding_sha256"] != _digest(binding)
        or decoded["method_kind"] != "deterministic-source-inspection-and-isolated-tests"
    ):
        raise ReviewExecutionRejected("server-observed source report identity drift")
    report_raw = output.split(b"\n", 1)[0]
    prefix = b"source_raw_diff_sha256:"
    raw = report_raw[len(prefix):].decode("ascii", errors="replace") if report_raw.startswith(prefix) else ""
    if decoded["source_raw_diff_sha256"] != raw or SHA256.fullmatch(raw) is None:
        raise ReviewExecutionRejected("server-observed source delta report mismatch")
    measures = decoded["measurements"]
    names = {
        "changed_paths", "inspected_paths", "python_statements",
        "defined_symbols", "json_contracts",
    }
    if (
        not isinstance(measures, dict)
        or set(measures) != names
        or any(type(value) is not int or value < 0 for value in measures.values())
        or measures["changed_paths"] < 1
        or measures["inspected_paths"] < 1
        or measures["inspected_paths"] != measures["changed_paths"]
    ):
        raise ReviewExecutionRejected("server-observed source inspection not substantive")
    summary = decoded["summary"]
    refs = decoded["evidence_refs"]
    if (
        not isinstance(summary, str)
        or len(" ".join(summary.split())) < 80
        or not isinstance(refs, list)
        or not 1 <= len(refs) <= MAX_REFERENCES
        or decoded["material_findings"] != 0
    ):
        raise ReviewExecutionRejected("server-observed source inspection report invalid")
    return {"summary": summary, "evidence_refs": refs, "material_findings": 0}

def _verified_sandbox_command(record: dict[str, Any], task: dict[str, Any]) -> None:
    """Verify the *actual* server task command hash and its no-write sandbox.

    A record with a signed isolation_sha256 but no bound argv is not evidence
    of isolation. Every mount/namespace flag is enumerated; later writable
    mount overrides and arbitrary commands are rejected.
    """
    command = record.get("sandbox_argv")
    if (
        not isinstance(command, list) or any(not isinstance(item, str) for item in command)
        or len(command) < 21
    ):
        raise ReviewExecutionRejected("self-review sandbox argv not observed")
    suite = METHOD_TEST_SUITE.get(record.get("axis"))
    worktree = record.get("worktree_path")
    if (
        suite is None or not isinstance(worktree, str)
        or not worktree.startswith("/") or ".." in Path(worktree).parts
        or _BWRAP_NIX.fullmatch(command[0]) is None
    ):
        raise ReviewExecutionRejected("self-review sandbox method/worktree invalid")
    prefix = [command[0], *_sandbox_bwrap_flags(worktree), "--"]
    binding = record.get("binding")
    # -I prevents untrusted PR-root json.py/ast.py/subprocess.py shadowing.
    tail = ["-I", "-B", "-c", trusted_phase_source(binding, record["axis"], worktree)]
    if (
        command[:len(prefix)] != prefix
        or len(command) != len(prefix) + 1 + len(tail)
        or _PYTHON_NIX.fullmatch(command[len(prefix)]) is None
        or command[len(prefix) + 1:] != tail
    ):
        raise ReviewExecutionRejected("self-review sandbox authority/argv invalid")
    argv_sha256 = hashlib.sha256(
        json.dumps(command, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    if task.get("argv_sha256") != argv_sha256:
        raise ReviewExecutionRejected("self-review sandbox command differs from task origin")
    expected_isolation = _digest({
        "argv_sha256": argv_sha256,
        "isolation_policy": "bwrap-readonly-no-net-v1",
        "axis": record.get("axis"),
    })
    if record.get("isolation_sha256") != expected_isolation:
        raise ReviewExecutionRejected("self-review signed isolation binding invalid")


def _verify_task_capture(
    record: dict[str, Any],
    original_output: bytes,
    *,
    capture_root: Path,
) -> None:
    """Require signed output bytes to match the retained server task capture.

    A signature over an arbitrary .out file is not execution provenance.
    Both the task's private managed output directory and immutable completed
    task observation must match before its bytes can count as a review PASS.
    """
    task = record["task"]
    task_id = task["id"]
    root_fd = _private_dir(capture_root)
    try:
        directory = f".grabowski-task-output-{task_id}-a1"
        if not re.fullmatch(r"\.grabowski-task-output-[0-9a-f]{24}-a1", directory):
            raise ReviewExecutionRejected("task output directory identity invalid")
        dir_fd = os.open(
            directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=root_fd,
        )
        try:
            folder = os.fstat(dir_fd)
            if (
                not stat.S_ISDIR(folder.st_mode)
                or folder.st_uid != os.getuid()
                or stat.S_IMODE(folder.st_mode) != 0o700
            ):
                raise ReviewExecutionRejected("task capture directory authority invalid")
            stdout = _private_read(dir_fd, "stdout.log", limit=MAX_OUTPUT)
            stderr = _private_read(dir_fd, "stderr.log", limit=MAX_OUTPUT, allow_empty=True)
        finally:
            os.close(dir_fd)
    finally:
        os.close(root_fd)
    raw = record.get("source_raw_diff_sha256")
    if (
        not isinstance(raw, str) or SHA256.fullmatch(raw) is None
        or not original_output.startswith(b"source_raw_diff_sha256:" + raw.encode() + b"\n")
    ):
        raise ReviewExecutionRejected("signed review task raw diff does not match execution")
    # The trusted inline worker explicitly sends the unittest transcript to
    # stdout. Reject any unexpected stderr or truncated/mutated capture.
    if stderr or stdout != original_output:
        raise ReviewExecutionRejected("signed self-review output differs from server task capture")


def _task_outcome(
    record: dict[str, Any], outcomes: Path, observed_output: bytes,
    *, capture_root: Path = CAPTURE_ROOT,
) -> None:
    task = record.get("task")
    if not isinstance(task, dict) or set(task) != {
        "id", "unit", "argv_sha256", "lifecycle_receipt_sha256",
    }:
        raise ReviewExecutionRejected("self-review task origin missing")
    task_id = task["id"]
    if not isinstance(task_id, str) or not re.fullmatch(r"[a-f0-9]{24}", task_id):
        raise ReviewExecutionRejected("self-review task id invalid")
    fd = _private_dir(outcomes)
    try:
        raw = _private_read(fd, task_id + ".json", limit=MAX_RECEIPT)
    finally:
        os.close(fd)
    try:
        payload = json.loads(raw)
    except (UnicodeError, ValueError) as exc:
        raise ReviewExecutionRejected("task lifecycle receipt JSON invalid") from exc
    if not isinstance(payload, dict):
        raise ReviewExecutionRejected("task lifecycle receipt shape invalid")
    provided = payload.get("receipt_sha256")
    without = {key: value for key, value in payload.items() if key != "receipt_sha256"}
    if (
        not isinstance(provided, str)
        or not SHA256.fullmatch(provided)
        or provided != _digest(without)
        or provided != task["lifecycle_receipt_sha256"]
    ):
        raise ReviewExecutionRejected("task lifecycle receipt digest not authentic")
    if (
        payload.get("task_id") != task_id
        or payload.get("state") != "completed"
        or payload.get("unit") != task["unit"]
        or payload.get("argv_sha256") != task["argv_sha256"]
        or payload.get("attempt") != 1
        or payload.get("execution_backend") != "systemd-user"
        or payload.get("systemd_scope") != "user"
        or not isinstance(payload.get("observation"), dict)
    ):
        raise ReviewExecutionRejected("self-review task execution identity mismatch")
    observation = payload["observation"]
    props = observation.get("properties")
    if (
        observation.get("state") != "completed"
        or not isinstance(props, dict)
        or props.get("Result") != "success"
        or props.get("ExecMainStatus") != "0"
    ):
        raise ReviewExecutionRejected("self-review server task completion not confirmed")
    _verified_sandbox_command(record, task)
    _verify_task_capture(record, observed_output, capture_root=capture_root)


def _source_reference(
    ref: str,
    *,
    head: str,
    repository: Path,
    read_source: Callable[[str, str], bytes] | None,
    base: str | None = None,
) -> None:
    match = REF.fullmatch(ref) if isinstance(ref, str) else None
    if match is None or ".." in Path(match["path"]).parts:
        raise ReviewExecutionRejected("unresolvable self-review evidence reference")
    chosen_revision = match["source_revision"] or head
    if chosen_revision != head and (base is None or chosen_revision != base):
        raise ReviewExecutionRejected("self-review source reference revision not bound")
    first = int(match["start"])
    last = int(match["end"] or match["start"])
    if first > last or last - first > 1000:
        raise ReviewExecutionRejected("self-review evidence range invalid")
    if read_source is not None:
        data = read_source(chosen_revision, match["path"])
    else:
        # Git blob SHA identities are content-addressed. Refuse oversized
        # content *before* spawning a process that could buffer its contents.
        target = f"{chosen_revision}:{match['path']}"
        try:
            size = subprocess.run(
                ["git", "--no-replace-objects", "-C", str(repository),
                 "cat-file", "-s", target],
                capture_output=True, timeout=15, check=False,
            )
            if (
                size.returncode != 0 or len(size.stdout) > 20
                or not size.stdout.strip().isdigit()
            ):
                raise ReviewExecutionRejected("self-review source blob size unavailable")
            expected_bytes = int(size.stdout.strip())
            if expected_bytes > MAX_SOURCE_BLOB:
                raise ReviewExecutionRejected("self-review referenced file over budget")
            proc = subprocess.run(
                ["git", "--no-replace-objects", "-C", str(repository),
                 "show", target],
                capture_output=True, timeout=15, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReviewExecutionRejected("self-review Git evidence unavailable") from exc
        if proc.returncode != 0 or len(proc.stdout) != expected_bytes:
            raise ReviewExecutionRejected("self-review referenced file unavailable")
        data = proc.stdout
    if not isinstance(data, bytes) or len(data) > MAX_SOURCE_BLOB or b"\x00" in data:
        raise ReviewExecutionRejected("self-review referenced file is not reviewable text")
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise ReviewExecutionRejected("self-review referenced text invalid") from exc
    if last > len(lines) or not any(lines[first - 1:last]):
        raise ReviewExecutionRejected("self-review evidence range not present")


class FirstPartyReviewAbsent(ReviewExecutionRejected):
    """No first-party session is bound to this review batch."""


def authenticated_first_party_issuer(
    connector_id: Any, evidence: Any, *, expected_tool: str,
) -> dict[str, Any]:
    """Project consumed signed-ingress evidence into a storable issuer receipt.

    This function accepts only the result of the server's one-call assertion
    consumer.  MCP tool schemas never expose an ``issuer`` argument, so caller
    JSON cannot select or replace this value.
    """
    if (
        not isinstance(connector_id, str)
        or FIRST_PARTY_CONNECTOR_RE.fullmatch(connector_id) is None
        # Other enrolled read/write connectors are not the primary operator.
        or connector_id != "primary"
        or expected_tool not in {
            FIRST_PARTY_TOOL_START, FIRST_PARTY_TOOL_READ,
            FIRST_PARTY_TOOL_SUBMIT,
        }
        or not isinstance(evidence, dict)
        or evidence.get("state") != "consumed"
        or evidence.get("single_use") is not True
        or evidence.get("transport_mode") != "signed-one-call-v1"
        or evidence.get("client_scope_kind") != "connector_capability"
        or evidence.get("tool_name") != expected_tool
    ):
        raise ReviewExecutionRejected("authenticated controller issuer absent")
    required_hashes = (
        "client_scope_sha256", "runtime_binding_sha256", "arguments_sha256",
        "consumption_receipt_sha256",
    )
    if any(
        not isinstance(evidence.get(name), str)
        or SHA256.fullmatch(evidence[name]) is None
        for name in required_hashes
    ):
        raise ReviewExecutionRejected("authenticated controller issuer malformed")
    request_id = evidence.get("request_id")
    if not isinstance(request_id, str) or ID.fullmatch(request_id) is None:
        raise ReviewExecutionRejected("authenticated controller request identity invalid")
    return {
        "schema_version": 1,
        "kind": FIRST_PARTY_ISSUER_KIND,
        "connector_id": connector_id,
        "client_scope_sha256": evidence["client_scope_sha256"],
        "runtime_binding_sha256": evidence["runtime_binding_sha256"],
        "request_id": request_id,
        "tool_name": expected_tool,
        "arguments_sha256": evidence["arguments_sha256"],
        "consumption_receipt_sha256": evidence["consumption_receipt_sha256"],
    }


def _validate_first_party_issuer(
    value: Any, *, expected_tool: str,
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "schema_version", "kind", "connector_id", "client_scope_sha256",
        "runtime_binding_sha256", "request_id", "tool_name",
        "arguments_sha256", "consumption_receipt_sha256",
    }:
        raise ReviewExecutionRejected("first-party issuer receipt shape invalid")
    if value.get("schema_version") != 1 or value.get("kind") != FIRST_PARTY_ISSUER_KIND:
        raise ReviewExecutionRejected("first-party issuer receipt identity invalid")
    return authenticated_first_party_issuer(
        value["connector_id"],
        {
            "state": "consumed", "single_use": True,
            "transport_mode": "signed-one-call-v1",
            "client_scope_kind": "connector_capability",
            **{key: value[key] for key in (
                "client_scope_sha256", "runtime_binding_sha256", "request_id",
                "tool_name", "arguments_sha256", "consumption_receipt_sha256",
            )},
        },
        expected_tool=expected_tool,
    )


def _first_party_principal(issuer: dict[str, Any]) -> dict[str, str]:
    return {
        "connector_id": issuer["connector_id"],
        "client_scope_sha256": issuer["client_scope_sha256"],
    }


def _ensure_private_state_directory(path: Path) -> None:
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) & 0o077
    ):
        raise ReviewExecutionRejected("first-party review state directory unsafe")


def _create_private_bytes(path: Path, data: bytes) -> None:
    if not isinstance(data, bytes):
        raise ReviewExecutionRejected("first-party review record bytes invalid")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor)


def _first_party_lock(root: Path, *, read_only: bool = False) -> int:
    if read_only:
        fd = _private_dir(root)
        os.close(fd)
    else:
        _ensure_private_state_directory(root)
    path = root / ".lock"
    descriptor = os.open(
        path,
        (os.O_RDONLY if read_only else os.O_RDWR | os.O_CREAT) | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    metadata = os.fstat(descriptor)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_nlink != 1
    ):
        os.close(descriptor)
        raise ReviewExecutionRejected("first-party review state lock unsafe")
    fcntl.flock(descriptor, fcntl.LOCK_SH if read_only else fcntl.LOCK_EX)
    return descriptor


def _release_first_party_lock(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _private_signing_key(path: Path) -> None:
    metadata = path.lstat()
    parent = path.parent.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != os.getuid()
        or stat.S_IMODE(parent.st_mode) & 0o077
    ):
        raise ReviewExecutionRejected("first-party review signing key unsafe")


def _sign_server_record(material: bytes, *, key: Path, signers: Path) -> bytes:
    _private_signing_key(key)
    try:
        result = subprocess.run(
            [
                _trusted_ssh_keygen(), "-Y", "sign", "-f", str(key),
                "-n", NAMESPACE,
            ],
            input=material, capture_output=True, timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReviewExecutionRejected("first-party review signer unavailable") from exc
    if result.returncode != 0:
        raise ReviewExecutionRejected("first-party review signature failed")
    _check_signature(material, result.stdout, signers)
    return result.stdout


def _rename_private_record(parent_fd: int, staged: str, destination: str) -> None:
    # Keep the standalone signature verifier independent of the MCP operator.
    # Linux renameat2(RENAME_NOREPLACE) publishes once without a hardlink window.
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as exc:
        raise ReviewExecutionRejected("atomic record publication unavailable") from exc
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent_fd, os.fsencode(staged), parent_fd, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise ReviewExecutionRejected("first-party record publication failed") from OSError(error, os.strerror(error))


def _publish_private_record(path: Path, data: bytes) -> None:
    """Publish a complete signed record without replacing an existing one."""

    parent_fd = _private_dir(path.parent)
    staged = ".signed-record-stage-" + secrets.token_hex(16)
    try:
        descriptor = os.open(
            staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=parent_fd,
        )
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # A hardlink-based publish would leave st_nlink == 2 after a crash.
        # Rename also keeps unfinished staging files outside the *.json history.
        _rename_private_record(parent_fd, staged, path.name)
        os.fsync(parent_fd)
    finally:
        try:
            os.unlink(staged, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        finally:
            os.close(parent_fd)


def _write_signed_record(
    path: Path, record: dict[str, Any], *, key: Path, signers: Path,
    max_bytes: int = MAX_RECEIPT, atomic: bool = False,
) -> tuple[str, str]:
    material = _canonical(record)
    if len(material) > max_bytes:
        raise ReviewExecutionRejected("first-party review receipt over budget")
    signature = _sign_server_record(material, key=key, signers=signers)
    if atomic:
        if len(signature) > MAX_RECORD_SIGNATURE:
            raise ReviewExecutionRejected("first-party record signature over budget")
        _publish_private_record(path, _canonical({
            "kind": SIGNED_RECORD_ENVELOPE_KIND,
            "record": record, "signature": signature.decode("ascii"),
        }))
    else:
        # Session creation still publishes its complete staged directory.
        # Retain the existing JSON/SIG layout for its batch-index bindings.
        _create_private_bytes(path, material)
        _create_private_bytes(path.with_suffix(".sig"), signature)
    return hashlib.sha256(material).hexdigest(), hashlib.sha256(signature).hexdigest()


def _read_signed_record(
    path: Path, *, signers: Path, root_owned_signers: bool,
    max_bytes: int | None = None,
) -> dict[str, Any]:
    if max_bytes is None:
        max_bytes = (
            FIRST_PARTY_MAX_SESSION_BYTES
            if path.name == "session.json" else MAX_RECEIPT
        )
    parent_fd = _private_dir(path.parent)
    try:
        material = _private_read(
            parent_fd, path.name, limit=max_bytes + 2 * MAX_RECORD_SIGNATURE + 256,
        )
        stored = _json_record(material)
        if stored.get("kind") == SIGNED_RECORD_ENVELOPE_KIND:
            if (
                set(stored) != {"kind", "record", "signature"}
                or not isinstance(stored["record"], dict)
                or not isinstance(stored["signature"], str)
                or not stored["signature"].isascii()
                or not 0 < len(stored["signature"]) <= MAX_RECORD_SIGNATURE
            ):
                raise ReviewExecutionRejected("first-party signed record envelope invalid")
            material = _canonical(stored["record"])
            signature = stored["signature"].encode("ascii")
        else:
            # Incomplete legacy pairs remain fail-closed, including old REJECTs.
            signature = _private_read(
                parent_fd, path.with_suffix(".sig").name, limit=MAX_RECORD_SIGNATURE,
            )
        if len(material) > max_bytes:
            raise ReviewExecutionRejected("first-party review receipt over budget")
    finally:
        os.close(parent_fd)
    _check_signature(
        material, signature,
        _allowed_signers(signers, root_owned=root_owned_signers),
    )
    return _json_record(material)


def _first_party_binding(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReviewExecutionRejected("first-party review binding absent")
    expected = {
        "repo", "pr", "base_sha", "head_sha", "diff_sha256",
        "review_batch_id", "review_purpose",
    }
    if value.get("review_purpose") == "post_merge_release":
        expected.add("release_binding")
    frozen = value.get("review_purpose") == "frozen_candidate"
    if frozen:
        expected.add("candidate_binding")
    if (
        set(value) != expected
        or not isinstance(value.get("repo"), str)
        or FIRST_PARTY_ALLOWED_REPO.fullmatch(value["repo"]) is None
        or type(value.get("pr")) is not int or (value["pr"] != 0 if frozen else value["pr"] <= 0)
        or any(
            not isinstance(value.get(name), str)
            or SHA40.fullmatch(value[name]) is None
            for name in ("base_sha", "head_sha")
        )
        or not isinstance(value.get("diff_sha256"), str)
        or SHA256.fullmatch(value["diff_sha256"]) is None
        or not isinstance(value.get("review_batch_id"), str)
        or ID.fullmatch(value["review_batch_id"]) is None
        or value.get("review_purpose") not in {"pull_request", "post_merge_release", "frozen_candidate"}
    ):
        raise ReviewExecutionRejected("first-party review binding invalid")
    if frozen:
        candidate = value["candidate_binding"]
        if (
            not isinstance(candidate, dict)
            or not isinstance(candidate.get("workspace_id"), str)
            or any(candidate.get(k) != value[k] for k in (
                "repo", "base_sha", "head_sha", "diff_sha256",
            ))
            or type(candidate.get("dirty")) is not bool
            or not isinstance(candidate.get("candidate"), dict)
            or candidate["candidate"].get("workspace_id") != candidate["workspace_id"]
        ):
            raise ReviewExecutionRejected("first-party frozen Candidate binding invalid")
    if value["review_purpose"] == "post_merge_release":
        release = value.get("release_binding")
        if (
            not isinstance(release, dict)
            or set(release) != {"serving_release_id", "serving_tree", "target_tree"}
            or not isinstance(release.get("serving_release_id"), str)
            or not release["serving_release_id"]
            or any(
                not isinstance(release.get(name), str)
                or SHA40.fullmatch(release[name]) is None
                for name in ("serving_tree", "target_tree")
            )
        ):
            raise ReviewExecutionRejected("first-party release binding invalid")
    return dict(value)


def _git_read(
    repository: Path, arguments: list[str], *, maximum: int, timeout: int = 30,
    input_data: bytes | None = None,
) -> bytes:
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith("GIT_")
    }
    environment.update({"GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
    argv = ["git", "--no-replace-objects", "-C", str(repository), *arguments]
    if arguments and arguments[0] == "diff" and input_data is None:
        # Keep the canonical full-index rendering and historical digest while
        # enforcing the shared cap before allocation, as Git produces bytes.
        try:
            return _bounded_git_capture(
                argv, cwd=str(repository), env=environment,
                stdout_limit=maximum, timeout=timeout,
            )
        except (OSError, BoundLocalDiffError, subprocess.SubprocessError) as exc:
            raise ReviewExecutionRejected("first-party review Git read failed or over budget") from exc
    try:
        result = subprocess.run(
            argv,
            capture_output=True, timeout=timeout, check=False,
            env=environment,
            **({"input": input_data} if input_data is not None else {}),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReviewExecutionRejected("first-party review Git read unavailable") from exc
    if result.returncode != 0 or len(result.stdout) > maximum:
        raise ReviewExecutionRejected("first-party review Git read failed or over budget")
    return result.stdout


def _first_party_diff(repository: Path, binding: dict[str, Any]) -> bytes:
    if binding.get("review_purpose") == "frozen_candidate":
        from grabowski_agent_role import read_bound_review_input_artifact
        from grabowski_agent_workspace import _ensure_root
        artifact = binding["candidate_binding"]["patch"]
        return read_bound_review_input_artifact(
            str(_ensure_root(create=False)), artifact["path"], artifact["sha256"],
        )
    return _git_read(
        repository,
        [
            "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
            "--ignore-submodules=none", "--unified=3", "--full-index",
            binding["base_sha"], binding["head_sha"], "--",
        ],
        maximum=FIRST_PARTY_MAX_DIFF_BYTES,
        timeout=60,
    )


# Git automatically extends abbreviated blob indexes as new objects appear,
# even when the reviewed Base and Head commits are identical. New sessions
# pin the complete indexes; historical signed renderings remain verifiable.
_FIRST_PARTY_FULL_INDEX_RE = re.compile(
    rb"(?m)^index ([a-f0-9]{40,64})\.\.([a-f0-9]{40,64})( [0-7]{6})?(\r?)$"
)


_FIRST_PARTY_LEGACY_INDEX_RE = re.compile(
    rb"index ([a-f0-9]{4,64})\.\.([a-f0-9]{4,64})( [0-7]{6})?(\r?)"
)


def _first_party_diff_from_signed_reads(
    full: bytes, session: dict[str, Any], *,
    session_root: Path, signers: Path, root_owned_signers: bool,
) -> bytes | None:
    """Recover exact legacy Git display only from authenticated complete reads.

    Each persisted diff chunk was actually returned to the controller and its
    SHA is inside a separately signed read receipt. A partial review cannot
    invent unread lines, and an old abbreviated blob must prefix the complete
    immutable Git object ID on that exact line.
    """
    try:
        lines = [part.encode("utf-8") for part in full.decode("utf-8").splitlines(keepends=True)]
    except UnicodeError as exc:
        raise ReviewExecutionRejected("first-party historical diff not text") from exc
    reads_root = session_root / "reads"
    fd = _private_dir(reads_root)
    try:
        with os.scandir(fd) as entries:
            names = sorted(entry.name for entry in entries)
    finally:
        os.close(fd)
    if len(names) > 8192:
        raise ReviewExecutionRejected("first-party historical read registry over budget")
    original: list[bytes | None] = [None] * len(lines)
    observed = False
    for name in names:
        if not name.endswith(".json"):
            continue
        read_id = name[:-5]
        if FIRST_PARTY_READ_ID_RE.fullmatch(read_id) is None:
            raise ReviewExecutionRejected("first-party historical read id invalid")
        record = _read_signed_record(
            reads_root / name, signers=signers,
            root_owned_signers=root_owned_signers,
        )
        if record.get("read_kind") != "diff":
            continue
        issuer = _validate_first_party_issuer(
            record.get("issuer"), expected_tool=FIRST_PARTY_TOOL_READ,
        )
        first, last = record.get("start_line"), record.get("end_line")
        if (
            record.get("schema_version") != 1
            or record.get("kind") != FIRST_PARTY_READ_KIND
            or record.get("read_id") != read_id
            or record.get("session_id") != session["session_id"]
            or record.get("binding_sha256") != session["binding_sha256"]
            or record.get("axis") not in REQUIRED_AXES
            or _first_party_principal(issuer) != session["issuer_principal"]
            or record.get("path") != ""
            or record.get("revision") != "head"
            or record.get("source_ref") is not None
            or type(first) is not int or type(last) is not int
            or not 1 <= first <= last <= len(lines)
            or last - first + 1 > FIRST_PARTY_MAX_READ_LINES
            or type(record.get("observed_at_unix")) is not int
            or not session["created_at_unix"] <= record["observed_at_unix"] <= session["expires_at_unix"]
        ):
            raise ReviewExecutionRejected("first-party historical signed diff read invalid")
        data_fd = _private_dir(reads_root)
        try:
            data = _private_read(
                data_fd, read_id + ".data",
                limit=FIRST_PARTY_MAX_READ_BYTES, allow_empty=False,
            )
        finally:
            os.close(data_fd)
        try:
            parts = [part.encode("utf-8") for part in data.decode("utf-8").splitlines(keepends=True)]
        except UnicodeError as exc:
            raise ReviewExecutionRejected("first-party historical signed diff not text") from exc
        if (
            record.get("data_bytes") != len(data)
            or record.get("data_sha256") != hashlib.sha256(data).hexdigest()
            or len(parts) != last - first + 1
        ):
            raise ReviewExecutionRejected("first-party historical signed diff data invalid")
        observed = True
        for index, item in enumerate(parts, first - 1):
            if original[index] is not None and original[index] != item:
                raise ReviewExecutionRejected("first-party historical signed diff reads disagree")
            original[index] = item
    if not observed or any(part is None for part in original):
        return None  # Incomplete signed history is never promoted to PASS.
    candidate = b"".join(part for part in original if part is not None)
    if hashlib.sha256(candidate).hexdigest() != session["canonical_diff_sha256"]:
        raise ReviewExecutionRejected("first-party historical signed diff digest mismatch")
    for current, past in zip(lines, original):
        if current == past:
            continue
        assert past is not None
        if current.endswith(b"\n") != past.endswith(b"\n"):
            raise ReviewExecutionRejected("first-party historical diff line changed")
        complete = _FIRST_PARTY_FULL_INDEX_RE.fullmatch(current.rstrip(b"\n"))
        abbreviated = _FIRST_PARTY_LEGACY_INDEX_RE.fullmatch(past.rstrip(b"\n"))
        if (
            complete is None or abbreviated is None
            or complete.group(3) != abbreviated.group(3)
            or complete.group(4) != abbreviated.group(4)
            or not complete.group(1).startswith(abbreviated.group(1))
            or not complete.group(2).startswith(abbreviated.group(2))
        ):
            raise ReviewExecutionRejected("first-party historical Git source line changed")
    return candidate


def _first_party_signed_diff(
    repository: Path, session: dict[str, Any], *,
    session_root: Path | None = None,
    signers: Path | None = None,
    root_owned_signers: bool = True,
) -> bytes:
    full = _first_party_diff(repository, session["binding"])
    expected = session.get("canonical_diff_sha256")
    if not isinstance(expected, str) or SHA256.fullmatch(expected) is None:
        raise ReviewExecutionRejected("first-party canonical diff identity invalid")
    if hashlib.sha256(full).hexdigest() == expected:
        return full

    if session["binding"].get("review_purpose") not in {
        "pull_request", "post_merge_release",
    } or _FIRST_PARTY_FULL_INDEX_RE.search(full) is None:
        raise ReviewExecutionRejected("first-party canonical diff drift")

    # An older fully inspected session carries the actual authenticated bytes.
    # Their per-blob abbreviations may differ within the same historical Git
    # display, or grow later as unrelated objects enter the repository.
    if session_root is not None and signers is not None:
        saved = _first_party_diff_from_signed_reads(
            full, session, session_root=session_root, signers=signers,
            root_owned_signers=root_owned_signers,
        )
        if saved is not None:
            return saved

    # A partially completed historical REJECT may not have read every line.
    # Recreate only bounded real Git legacy displays, verify their exact signed
    # digest, and otherwise BLOCK (never ignore the old material decision).
    for width in range(4, 15):
        rendered = _git_read(
            repository,
            ["diff", "--no-ext-diff", "--no-textconv", "--no-renames",
             "--ignore-submodules=none", "--unified=3", f"--abbrev={width}",
             session["binding"]["base_sha"], session["binding"]["head_sha"], "--"],
            maximum=FIRST_PARTY_MAX_DIFF_BYTES, timeout=15,
        )
        if hashlib.sha256(rendered).hexdigest() == expected:
            return rendered

    # Preserve a bounded fallback for historical explicit uniform widths.
    for width in range(4, 64):
        shortened = _FIRST_PARTY_FULL_INDEX_RE.sub(
            lambda match: (
                b"index " + match.group(1)[:width] + b".."
                + match.group(2)[:width] + (match.group(3) or b"")
                + (match.group(4) or b"")
            ),
            full,
        )
        if shortened != full and hashlib.sha256(shortened).hexdigest() == expected:
            return shortened
    raise ReviewExecutionRejected("first-party canonical diff drift")

def _first_party_changed_paths(
    repository: Path, binding: dict[str, Any],
) -> list[str]:
    if binding.get("review_purpose") == "frozen_candidate":
        return list(binding["candidate_binding"]["changed_paths"])
    raw = _git_read(
        repository,
        [
            "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
            "--ignore-submodules=none", "--name-only", "-z",
            binding["base_sha"], binding["head_sha"], "--",
        ],
        maximum=FIRST_PARTY_MAX_DIFF_BYTES,
        timeout=60,
    )
    if not raw or not raw.endswith(b"\x00"):
        raise ReviewExecutionRejected("first-party review changed paths absent")
    try:
        paths = [item.decode("utf-8") for item in raw[:-1].split(b"\x00")]
    except UnicodeError as exc:
        raise ReviewExecutionRejected("first-party changed path encoding invalid") from exc
    if (
        not 1 <= len(paths) <= FIRST_PARTY_MAX_CHANGED_PATHS
        or len(paths) != len(set(paths))
        or any(
            not path or len(path) > 512 or ".." in Path(path).parts
            or re.fullmatch(r"[A-Za-z0-9_.@+/\[\]-]+", path) is None
            for path in paths
        )
    ):
        raise ReviewExecutionRejected("first-party changed path set invalid")
    return paths


def _read_private_json(path: Path) -> dict[str, Any]:
    fd = _private_dir(path.parent)
    try:
        raw = _private_read(fd, path.name, limit=MAX_RECEIPT)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw, object_pairs_hook=_unique_semantic_json_object)
    except (ValueError, UnicodeError) as exc:
        raise ReviewExecutionRejected("private workspace JSON invalid") from exc
    if not isinstance(value, dict):
        raise ReviewExecutionRejected("private workspace JSON must be an object")
    return value


def _first_party_source_blob(repository: Path, binding: dict[str, Any], path: str, revision: str) -> bytes:
    if binding.get("review_purpose") == "frozen_candidate" and revision == "head":
        from grabowski_agent_role import safe_untracked_file
        from pathlib import PurePosixPath
        target = safe_untracked_file(repository, PurePosixPath(path))
        if target.stat().st_size > MAX_SOURCE_BLOB:
            raise ReviewExecutionRejected("first-party Candidate source over budget")
        return target.read_bytes()
    chosen = binding["base_sha"] if revision == "base" else binding["head_sha"]
    return _git_read(repository, ["show", chosen + ":" + path], maximum=MAX_SOURCE_BLOB)


def _assert_plan_source(plan: dict[str, Any]) -> tuple[dict[str, Any], Path, str]:
    if not isinstance(plan, dict) or plan.get("schema_version") != 1:
        raise ReviewExecutionRejected("first-party review plan invalid")
    kind = plan.get("kind")
    if kind == "grabowski_self_review_execution_plan":
        if not isinstance(plan.get("tasks"), dict) or set(plan["tasks"]) != set(REQUIRED_AXES):
            raise ReviewExecutionRejected("first-party review plan invalid")
    elif kind == "grabowski_first_party_review_plan":
        if "tasks" in plan:
            raise ReviewExecutionRejected("first-party direct plan contains technical tasks")
    else:
        raise ReviewExecutionRejected("first-party review plan invalid")
    binding = _first_party_binding(plan.get("binding"))
    worktree_raw = plan.get("worktree")
    source_raw = plan.get("source_raw_diff_sha256")
    if (
        not isinstance(worktree_raw, str) or not worktree_raw.startswith("/")
        or ".." in Path(worktree_raw).parts
        or not isinstance(source_raw, str) or SHA256.fullmatch(source_raw) is None
    ):
        raise ReviewExecutionRejected("first-party review plan source invalid")
    from grabowski_self_review_producer import _current_source
    worktree = Path(worktree_raw).resolve(strict=True)
    if _current_source(
        worktree, binding,
        committed_pr_objects=kind == "grabowski_first_party_review_plan",
    ) != source_raw:
        raise ReviewExecutionRejected("first-party review plan source drift")
    return binding, worktree, source_raw


def start_first_party_review_session(
    plan: dict[str, Any], issuer: dict[str, Any], *,
    root: Path = FIRST_PARTY_REVIEW_ROOT,
    key: Path = SIGNING_KEY,
    signers: Path = TRUSTED_SIGNERS,
    root_owned_signers: bool = True,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Create or resume the exact authenticated PR review batch."""
    authenticated = _validate_first_party_issuer(
        issuer, expected_tool=FIRST_PARTY_TOOL_START,
    )
    signers = _allowed_signers(signers, root_owned=root_owned_signers)
    binding, worktree, source_raw = _assert_plan_source(plan)
    diff = _first_party_diff(worktree, binding)
    canonical_diff_sha256 = hashlib.sha256(diff).hexdigest()
    changed_paths = _first_party_changed_paths(worktree, binding)
    observed_at = int(time.time()) if now_unix is None else now_unix
    if type(observed_at) is not int or observed_at < 0:
        raise ReviewExecutionRejected("first-party session observation time invalid")
    session_id = secrets.token_hex(16)
    nonce = secrets.token_hex(16)
    session = {
        "schema_version": 1,
        "kind": FIRST_PARTY_SESSION_KIND,
        "session_id": session_id,
        "session_nonce_sha256": hashlib.sha256(nonce.encode("ascii")).hexdigest(),
        "binding": binding,
        "binding_sha256": _digest(binding),
        "worktree": str(worktree),
        "source_raw_diff_sha256": source_raw,
        "canonical_diff_sha256": canonical_diff_sha256,
        "changed_paths": changed_paths,
        "issuer_principal": _first_party_principal(authenticated),
        "start_issuer": authenticated,
        "created_at_unix": observed_at,
        "expires_at_unix": observed_at + FIRST_PARTY_SESSION_TTL_SECONDS,
    }
    lock = _first_party_lock(root)
    try:
        batches = root / "batches"
        sessions = root / "sessions"
        _ensure_private_state_directory(batches)
        _ensure_private_state_directory(sessions)
        index_path = batches / (binding["review_batch_id"] + ".json")
        if index_path.exists():
            if binding["review_purpose"] != "pull_request":
                raise ReviewExecutionRejected("first-party review batch already has a session")
            return _resume_first_party_pr_session(
                index_path, session, nonce, authenticated, root=root,
                key=key, signers=signers, root_owned_signers=root_owned_signers,
                now_unix=observed_at,
            )
        session_root = sessions / session_id
        # Incomplete starts (including crash leftovers) must stay outside the
        # authenticated history scanned under sessions/.
        with tempfile.TemporaryDirectory(prefix=".session-stage-", dir=root) as stage:
            staged_root = Path(stage) / session_id
            _ensure_private_state_directory(staged_root)
            _ensure_private_state_directory(staged_root / "reads")
            _ensure_private_state_directory(staged_root / "axes")
            receipt_sha256, signature_sha256 = _write_signed_record(
                staged_root / "session.json", session, key=key, signers=signers,
                max_bytes=FIRST_PARTY_MAX_SESSION_BYTES,
            )
            _read_signed_record(
                staged_root / "session.json", signers=signers,
                root_owned_signers=root_owned_signers,
            )
            if session_root.exists() or session_root.is_symlink():
                raise ReviewExecutionRejected("first-party review session already exists")
            staged_root.rename(session_root)
        index = {
            "schema_version": 1,
            "kind": "grabowski_first_party_review_batch_index_v1",
            "review_batch_id": binding["review_batch_id"],
            "session_id": session_id,
            "binding_sha256": session["binding_sha256"],
            "session_receipt_sha256": receipt_sha256,
            "session_signature_sha256": signature_sha256,
        }
        _create_private_bytes(index_path, _canonical(index))
    finally:
        _release_first_party_lock(lock)
    return {
        "status": "review_session_started",
        "review_session_id": session_id,
        "session_nonce": nonce,
        "review_batch_id": binding["review_batch_id"],
        "head_sha": binding["head_sha"],
        "canonical_diff_sha256": session["canonical_diff_sha256"],
        "required_axes": list(REQUIRED_AXES),
        "expires_at_unix": session["expires_at_unix"],
        "does_not_establish": ["source_inspection", "semantic_review", "review_pass"],
    }


def _load_first_party_session_record(
    session_id: str, *, root: Path, signers: Path,
    root_owned_signers: bool, now_unix: int, require_fresh: bool,
) -> tuple[dict[str, Any], Path]:
    if not isinstance(session_id, str) or ID.fullmatch(session_id) is None:
        raise ReviewExecutionRejected("first-party session identity invalid")
    session_root = root / "sessions" / session_id
    record = _read_signed_record(
        session_root / "session.json", signers=signers,
        root_owned_signers=root_owned_signers,
    )
    if (
        set(record) != {
            "schema_version", "kind", "session_id", "session_nonce_sha256",
            "binding", "binding_sha256", "worktree", "source_raw_diff_sha256",
            "canonical_diff_sha256", "changed_paths", "issuer_principal",
            "start_issuer", "created_at_unix", "expires_at_unix",
        }
        or record.get("schema_version") != 1
        or record.get("kind") != FIRST_PARTY_SESSION_KIND
        or record.get("session_id") != session_id
        or not isinstance(record.get("session_nonce_sha256"), str)
        or SHA256.fullmatch(record["session_nonce_sha256"]) is None
        or record.get("binding_sha256") != _digest(_first_party_binding(record.get("binding")))
        or not isinstance(record.get("changed_paths"), list)
        or not isinstance(record.get("issuer_principal"), dict)
        or _validate_first_party_issuer(
            record.get("start_issuer"), expected_tool=FIRST_PARTY_TOOL_START,
        ) != record.get("start_issuer")
    ):
        raise ReviewExecutionRejected("first-party session receipt invalid")
    if record["issuer_principal"] != _first_party_principal(record["start_issuer"]):
        raise ReviewExecutionRejected("first-party session principal mismatch")
    if (
        type(record.get("created_at_unix")) is not int
        or type(record.get("expires_at_unix")) is not int
        or record["expires_at_unix"] - record["created_at_unix"]
        != FIRST_PARTY_SESSION_TTL_SECONDS
        or (require_fresh and now_unix > record["expires_at_unix"])
    ):
        raise ReviewExecutionRejected("first-party review session expired")
    return record, session_root


FIRST_PARTY_RESUME_KIND = "grabowski_first_party_review_resume_v1"


def _resume_first_party_pr_session(
    index_path: Path, proposed: dict[str, Any], nonce: str,
    authenticated: dict[str, Any], *, root: Path, key: Path, signers: Path,
    root_owned_signers: bool, now_unix: int,
) -> dict[str, Any]:
    """Under the existing publication lock, issue a credential for one existing PR session.

    A fresh signed START from the same principal is required. Neither the original
    session, original credential hash, read receipts nor axis receipts are rewritten.
    The new credential expires at the original deadline and grants no new revision.
    """
    fd = _private_dir(index_path.parent)
    try:
        index = _json_record(_private_read(fd, index_path.name, limit=4096))
    finally:
        os.close(fd)
    if (
        set(index) != {
            "schema_version", "kind", "review_batch_id", "session_id",
            "binding_sha256", "session_receipt_sha256", "session_signature_sha256",
        }
        or index.get("schema_version") != 1
        or index.get("kind") != "grabowski_first_party_review_batch_index_v1"
        or index.get("review_batch_id") != proposed["binding"]["review_batch_id"]
        or index.get("binding_sha256") != proposed["binding_sha256"]
    ):
        raise ReviewExecutionRejected("first-party resume batch index invalid")
    session, session_root = _load_first_party_session_record(
        index.get("session_id"), root=root, signers=signers,
        root_owned_signers=root_owned_signers, now_unix=now_unix, require_fresh=True,
    )
    _issuer_matches_session(authenticated, session, expected_tool=FIRST_PARTY_TOOL_START)
    fd = _private_dir(session_root)
    try:
        signature = _private_read(fd, "session.sig", limit=MAX_RECORD_SIGNATURE)
    finally:
        os.close(fd)
    if (
        hashlib.sha256(_canonical(session)).hexdigest() != index.get("session_receipt_sha256")
        or hashlib.sha256(signature).hexdigest() != index.get("session_signature_sha256")
        or session["binding"]["review_purpose"] != "pull_request"
        or any(session.get(k) != proposed.get(k) for k in (
            "binding", "binding_sha256", "worktree", "source_raw_diff_sha256",
            "canonical_diff_sha256", "changed_paths",
        ))
        or now_unix < session["created_at_unix"]
    ):
        raise ReviewExecutionRejected("first-party resume crossed review source")
    _, completed = _verified_session_progress(
        session, session_root, signers=signers, root_owned_signers=root_owned_signers,
    )
    pending = [axis for axis in REQUIRED_AXES if axis not in completed]
    if not pending:
        raise ReviewExecutionRejected("first-party review session already complete")
    nonce_hash = hashlib.sha256(nonce.encode("ascii")).hexdigest()
    credentials = session_root / "resume-credentials"
    _ensure_private_state_directory(credentials)
    receipt = {
        "schema_version": 1, "kind": FIRST_PARTY_RESUME_KIND,
        "session_id": session["session_id"], "binding_sha256": session["binding_sha256"],
        "session_receipt_sha256": index["session_receipt_sha256"],
        "nonce_sha256": nonce_hash, "issuer": authenticated, "issued_at_unix": now_unix,
    }
    _write_signed_record(
        credentials / (nonce_hash + ".json"), receipt, key=key, signers=signers,
        atomic=True,
    )
    return {
        "status": "review_session_resumed",
        "review_session_id": session["session_id"], "session_nonce": nonce,
        "review_batch_id": session["binding"]["review_batch_id"],
        "head_sha": session["binding"]["head_sha"],
        "canonical_diff_sha256": session["canonical_diff_sha256"],
        "required_axes": list(REQUIRED_AXES), "pending_axes": pending,
        "axis_receipts": {axis: _digest(row) for axis, row in completed.items()},
        "expires_at_unix": session["expires_at_unix"],
        "does_not_establish": ["source_inspection", "semantic_review", "review_pass"],
    }


def _load_first_party_session(
    session_id: str, nonce: str, *, root: Path, signers: Path,
    root_owned_signers: bool, now_unix: int, require_fresh: bool,
) -> tuple[dict[str, Any], Path]:
    if not isinstance(nonce, str) or ID.fullmatch(nonce) is None:
        raise ReviewExecutionRejected("first-party session identity invalid")
    record, session_root = _load_first_party_session_record(
        session_id, root=root, signers=signers, root_owned_signers=root_owned_signers,
        now_unix=now_unix, require_fresh=require_fresh,
    )
    nonce_hash = hashlib.sha256(nonce.encode("ascii")).hexdigest()
    if record["session_nonce_sha256"] == nonce_hash:
        return record, session_root
    # The caller cannot supply a resumption assertion. It must have been
    # published by the normal authenticated START and server signing path.
    try:
        resumed = _read_signed_record(
            session_root / "resume-credentials" / (nonce_hash + ".json"),
            signers=signers, root_owned_signers=root_owned_signers,
        )
    except FileNotFoundError as exc:
        raise ReviewExecutionRejected("first-party session receipt invalid") from exc
    if (
        set(resumed) != {
            "schema_version", "kind", "session_id", "binding_sha256",
            "session_receipt_sha256", "nonce_sha256", "issuer", "issued_at_unix",
        }
        or resumed.get("schema_version") != 1
        or resumed.get("kind") != FIRST_PARTY_RESUME_KIND
        or record["binding"]["review_purpose"] != "pull_request"
        or resumed.get("session_id") != session_id
        or resumed.get("binding_sha256") != record["binding_sha256"]
        or resumed.get("session_receipt_sha256") != hashlib.sha256(_canonical(record)).hexdigest()
        or resumed.get("nonce_sha256") != nonce_hash
        or type(resumed.get("issued_at_unix")) is not int
        or not record["created_at_unix"] <= resumed["issued_at_unix"] <= min(
            now_unix, record["expires_at_unix"],
        )
    ):
        raise ReviewExecutionRejected("first-party resume credential invalid")
    _issuer_matches_session(resumed.get("issuer"), record, expected_tool=FIRST_PARTY_TOOL_START)
    return record, session_root


def _assert_first_party_source_current(
    session: dict[str, Any], *,
    session_root: Path | None = None,
    signers: Path | None = None,
    root_owned_signers: bool = True,
) -> Path:
    binding = session["binding"]
    worktree = Path(session["worktree"])
    from grabowski_self_review_producer import _current_source
    if _current_source(
        worktree, binding, committed_pr_objects=True,
    ) != session["source_raw_diff_sha256"]:
        raise ReviewExecutionRejected("first-party review source revision drift")
    _first_party_signed_diff(
        worktree, session, session_root=session_root, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    return worktree


def _issuer_matches_session(
    issuer: dict[str, Any], session: dict[str, Any], *, expected_tool: str,
) -> dict[str, Any]:
    authenticated = _validate_first_party_issuer(issuer, expected_tool=expected_tool)
    if _first_party_principal(authenticated) != session["issuer_principal"]:
        raise ReviewExecutionRejected("first-party issuer crossed controller session")
    return authenticated


def record_first_party_source_read(
    session_id: str, nonce: str, axis: str, read_kind: str,
    path: str, revision: str, start_line: int, end_line: int,
    issuer: dict[str, Any], *,
    root: Path = FIRST_PARTY_REVIEW_ROOT,
    key: Path = SIGNING_KEY,
    signers: Path = TRUSTED_SIGNERS,
    root_owned_signers: bool = True,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Read immutable Git bytes and persist exactly what the controller received."""
    observed_at = int(time.time()) if now_unix is None else now_unix
    session, session_root = _load_first_party_session(
        session_id, nonce, root=root, signers=signers,
        root_owned_signers=root_owned_signers, now_unix=observed_at,
        require_fresh=True,
    )
    authenticated = _issuer_matches_session(
        issuer, session, expected_tool=FIRST_PARTY_TOOL_READ,
    )
    signers = _allowed_signers(signers, root_owned=root_owned_signers)
    if axis not in REQUIRED_AXES:
        raise ReviewExecutionRejected("first-party source read axis invalid")
    worktree = _assert_first_party_source_current(
        session, session_root=session_root, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    binding = session["binding"]
    source_ref: str | None = None
    diff_total_lines: int | None = None
    if read_kind == "diff":
        if (
            path != "" or revision != "head"
            or type(start_line) is not int or type(end_line) is not int
            or start_line < 1 or end_line < start_line
            or end_line - start_line + 1 > FIRST_PARTY_MAX_READ_LINES
        ):
            raise ReviewExecutionRejected("first-party canonical diff read shape invalid")
        try:
            lines = _first_party_signed_diff(
                worktree, session, session_root=session_root, signers=signers,
                root_owned_signers=root_owned_signers,
            ).decode("utf-8").splitlines(keepends=True)
        except UnicodeError as exc:
            raise ReviewExecutionRejected("first-party canonical diff is not reviewable text") from exc
        diff_total_lines = len(lines)
        if end_line > diff_total_lines:
            raise ReviewExecutionRejected("first-party canonical diff range invalid")
        data = "".join(lines[start_line - 1:end_line]).encode("utf-8")
        if not data or len(data) > FIRST_PARTY_MAX_READ_BYTES:
            raise ReviewExecutionRejected("first-party canonical diff chunk over budget")
    elif read_kind == "source":
        if (
            not isinstance(path, str) or path not in session["changed_paths"]
            or revision not in {"base", "head"}
            or type(start_line) is not int or type(end_line) is not int
            or start_line < 1 or end_line < start_line
            or end_line - start_line + 1 > FIRST_PARTY_MAX_READ_LINES
        ):
            raise ReviewExecutionRejected("first-party source read range invalid")
        chosen = binding["base_sha"] if revision == "base" else binding["head_sha"]
        blob = _first_party_source_blob(worktree, binding, path, revision)
        if b"\x00" in blob:
            raise ReviewExecutionRejected("first-party source read is not text")
        try:
            lines = blob.decode("utf-8").splitlines(keepends=True)
        except UnicodeError as exc:
            raise ReviewExecutionRejected("first-party source read encoding invalid") from exc
        if end_line > len(lines) or not any(line.strip() for line in lines[start_line - 1:end_line]):
            raise ReviewExecutionRejected("first-party source read range absent")
        data = "".join(lines[start_line - 1:end_line]).encode("utf-8")
        if len(data) > FIRST_PARTY_MAX_READ_BYTES:
            raise ReviewExecutionRejected("first-party source read over budget")
        suffix = "" if revision == "head" else ":" + binding["base_sha"]
        source_ref = f"{path}{suffix}:L{start_line}-L{end_line}"
    else:
        raise ReviewExecutionRejected("first-party read kind invalid")
    read_id = secrets.token_hex(16)
    record = {
        "schema_version": 1, "kind": FIRST_PARTY_READ_KIND,
        "read_id": read_id, "session_id": session_id,
        "binding_sha256": session["binding_sha256"], "axis": axis,
        "read_kind": read_kind, "path": path, "revision": revision,
        "start_line": start_line, "end_line": end_line,
        "source_ref": source_ref, "data_sha256": hashlib.sha256(data).hexdigest(),
        "data_bytes": len(data), "issuer": authenticated,
        "observed_at_unix": observed_at,
    }
    result = {
        "status": "source_read_recorded", "review_session_id": session_id,
        "axis": axis, "read_id": read_id, "read_kind": read_kind,
        "source_ref": source_ref, "content": data.decode("utf-8"),
        "content_sha256": record["data_sha256"],
        **(
            {"diff_total_lines": diff_total_lines,
             "canonical_diff_sha256": session["canonical_diff_sha256"]}
            if read_kind == "diff" else {}
        ),
        "does_not_establish": ["semantic_review", "axis_verdict", "review_pass"],
    }
    # Must pass the exact typed MCP wire budget before signing anything: an
    # undelivered read may never count toward full signed diff coverage.
    first_party_source_read_wire_budget_validate(result)
    lock = _first_party_lock(root)
    try:
        _assert_first_party_source_current(
            session, session_root=session_root, signers=signers,
            root_owned_signers=root_owned_signers,
        )
        reads = session_root / "reads"
        _create_private_bytes(reads / (read_id + ".data"), data)
        _write_signed_record(
            reads / (read_id + ".json"), record, key=key, signers=signers,
            atomic=True,
        )
    finally:
        _release_first_party_lock(lock)
    return result


def _load_first_party_reads(
    session: dict[str, Any], session_root: Path, *,
    signers: Path, root_owned_signers: bool, repository: Path,
) -> list[dict[str, Any]]:
    reads_root = session_root / "reads"
    validation_fd = _private_dir(reads_root)
    os.close(validation_fd)  # Validation only; per-record reads reopen safely.
    records: list[dict[str, Any]] = []
    # Cache only within this verification: every signed chunk is still checked.
    diff_lines: list[str] | None = None
    diff_sha256: str | None = None
    request_ids: set[str] = {session["start_issuer"]["request_id"]}
    for path in sorted(reads_root.glob("*.json")):
        if FIRST_PARTY_READ_ID_RE.fullmatch(path.stem) is None:
            raise ReviewExecutionRejected("first-party read record name invalid")
        record = _read_signed_record(
            path, signers=signers, root_owned_signers=root_owned_signers,
        )
        issuer = _validate_first_party_issuer(
            record.get("issuer"), expected_tool=FIRST_PARTY_TOOL_READ,
        )
        if (
            set(record) != {
                "schema_version", "kind", "read_id", "session_id",
                "binding_sha256", "axis", "read_kind", "path", "revision",
                "start_line", "end_line", "source_ref", "data_sha256",
                "data_bytes", "issuer", "observed_at_unix",
            }
            or record.get("schema_version") != 1
            or record.get("kind") != FIRST_PARTY_READ_KIND
            or record.get("read_id") != path.stem
            or record.get("session_id") != session["session_id"]
            or record.get("binding_sha256") != session["binding_sha256"]
            or record.get("axis") not in REQUIRED_AXES
            or _first_party_principal(issuer) != session["issuer_principal"]
            or issuer["request_id"] in request_ids
            or type(record.get("observed_at_unix")) is not int
            or not session["created_at_unix"] <= record["observed_at_unix"] <= session["expires_at_unix"]
        ):
            raise ReviewExecutionRejected("first-party read receipt invalid or replayed")
        request_ids.add(issuer["request_id"])
        parent_fd = _private_dir(reads_root)
        try:
            data = _private_read(
                parent_fd, path.stem + ".data", limit=FIRST_PARTY_MAX_DIFF_BYTES,
                allow_empty=True,
            )
        finally:
            os.close(parent_fd)
        if (
            record.get("data_bytes") != len(data)
            or record.get("data_sha256") != hashlib.sha256(data).hexdigest()
        ):
            raise ReviewExecutionRejected("first-party persisted source read changed")
        if record["read_kind"] == "diff":
            if diff_lines is None:
                try:
                    complete_diff = _first_party_signed_diff(
                        repository, session, session_root=session_root,
                        signers=signers, root_owned_signers=root_owned_signers,
                    )
                    diff_lines = complete_diff.decode("utf-8").splitlines(keepends=True)
                except UnicodeError as exc:
                    raise ReviewExecutionRejected("first-party canonical diff not text") from exc
                diff_sha256 = hashlib.sha256(complete_diff).hexdigest()
            lines = diff_lines
            first, last = record["start_line"], record["end_line"]
            if (
                record["path"] != "" or record["revision"] != "head"
                or type(first) is not int or type(last) is not int
                or first < 1 or last < first or last > len(lines)
                or last - first + 1 > FIRST_PARTY_MAX_READ_LINES
                or record["source_ref"] is not None
                or diff_sha256 != session["canonical_diff_sha256"]
                or data != "".join(lines[first - 1:last]).encode("utf-8")
                or len(data) > FIRST_PARTY_MAX_READ_BYTES
            ):
                raise ReviewExecutionRejected("first-party canonical diff chunk invalid")
        elif record["read_kind"] == "source":
            match = REF.fullmatch(record.get("source_ref", ""))
            chosen = (
                session["binding"]["base_sha"]
                if record["revision"] == "base"
                else session["binding"]["head_sha"]
            )
            if (
                match is None or match["path"] != record["path"]
                or int(match["start"]) != record["start_line"]
                or int(match["end"] or match["start"]) != record["end_line"]
                or chosen != (match["source_revision"] or session["binding"]["head_sha"])
                or record["path"] not in session["changed_paths"]
            ):
                raise ReviewExecutionRejected("first-party source read binding invalid")
            blob = _first_party_source_blob(
                repository, session["binding"], record["path"], record["revision"],
            )
            try:
                lines = blob.decode("utf-8").splitlines(keepends=True)
            except UnicodeError as exc:
                raise ReviewExecutionRejected("first-party source blob invalid") from exc
            expected = "".join(
                lines[record["start_line"] - 1:record["end_line"]]
            ).encode("utf-8")
            if data != expected:
                raise ReviewExecutionRejected("first-party source read bytes mismatch")
        else:
            raise ReviewExecutionRejected("first-party persisted read kind invalid")
        records.append({**record, "_data": data})
    return records


def _first_party_report_reads(
    report: Any, axis: str, reads: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Select existing authenticated session evidence, never fabricate a re-read."""
    if isinstance(report, dict) and report.get("reuse_session_reads") is True:
        return reads
    return [item for item in reads if item["axis"] == axis]


def _read_covers_reference(
    reference: Any, *, axis: str | None, reads: list[dict[str, Any]],
    binding: dict[str, Any],
) -> bool:
    match = REF.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        return False
    revision = match["source_revision"] or binding["head_sha"]
    first = int(match["start"])
    last = int(match["end"] or match["start"])
    return any(
        (axis is None or item["axis"] == axis)
        and item["read_kind"] == "source"
        and item["path"] == match["path"]
        and (
            binding.get("review_purpose") != "frozen_candidate"
            or item["revision"] == ("base" if match["source_revision"] else "head")
        )
        and (
            binding["base_sha"] if item["revision"] == "base"
            else binding["head_sha"]
        ) == revision
        and item["start_line"] <= first <= last <= item["end_line"]
        for item in reads
    )


def _substantive_text(value: Any, minimum: int, maximum: int) -> bool:
    return (
        isinstance(value, str)
        and value == value.strip()
        and minimum <= len(" ".join(value.split())) <= maximum
    )


def _validate_first_party_report(
    report: Any, *, axis: str, reads: list[dict[str, Any]],
    binding: dict[str, Any], prior_observations: set[str],
) -> dict[str, Any]:
    if not isinstance(report, dict) or set(report) - {"coverage_reuse_batch_id", "generated_mirror_coverage", "reuse_session_reads"} != {
        "axis", "verdict", "summary", "axis_observations", "evidence_refs",
        "reviewed_risks", "findings",
    }:
        raise ReviewExecutionRejected("first-party axis report shape invalid")
    if "reuse_session_reads" in report and report["reuse_session_reads"] is not True:
        raise ReviewExecutionRejected("first-party session read reuse selector invalid")
    reads = _first_party_report_reads(report, axis, reads)
    read_axis = None if report.get("reuse_session_reads") is True else axis
    if "coverage_reuse_batch_id" in report:
        prior = report["coverage_reuse_batch_id"]
        if (
            axis != REQUIRED_AXES[0]
            or binding.get("review_purpose") != "pull_request"
            or report.get("verdict") != "PASS"
            or not isinstance(prior, str) or ID.fullmatch(prior) is None
            or prior == binding["review_batch_id"]
        ):
            raise ReviewExecutionRejected("first-party coverage reuse selector invalid")
    if "generated_mirror_coverage" in report and (
        axis != REQUIRED_AXES[0]
        or binding.get("review_purpose") != "pull_request"
        or binding.get("repo", "").lower() != "heimgewebe/commonworld"
        or report.get("verdict") != "PASS"
        or report["generated_mirror_coverage"] is not True
    ):
        raise ReviewExecutionRejected("first-party generated mirror selector invalid")
    if report.get("axis") != axis or report.get("verdict") not in {"PASS", "REJECT"}:
        raise ReviewExecutionRejected("first-party axis report verdict invalid")
    if not _substantive_text(report.get("summary"), 160, 8000):
        raise ReviewExecutionRejected("first-party semantic summary inadequate")
    observations = report.get("axis_observations")
    if (
        not isinstance(observations, list) or not 2 <= len(observations) <= 8
        or any(not _substantive_text(item, 80, 2000) for item in observations)
        or len(observations) != len(set(observations))
        or any(item in prior_observations for item in observations)
    ):
        raise ReviewExecutionRejected("first-party axis observations not distinct")
    refs = report.get("evidence_refs")
    if (
        not isinstance(refs, list) or not 2 <= len(refs) <= MAX_REFERENCES
        or len(refs) != len(set(refs))
        or any(not _read_covers_reference(
            item, axis=read_axis, reads=reads, binding=binding,
        ) for item in refs)
    ):
        raise ReviewExecutionRejected("first-party report lacks observed source references")
    if not any(item["read_kind"] == "diff" for item in reads):
        raise ReviewExecutionRejected("first-party axis canonical diff was not read")
    risks = report.get("reviewed_risks")
    if not isinstance(risks, list) or not 2 <= len(risks) <= 16:
        raise ReviewExecutionRejected("first-party report requires two reviewed risks")
    risk_names: set[str] = set()
    assessments: set[str] = set()
    material_risk = False
    for risk in risks:
        if (
            not isinstance(risk, dict)
            or set(risk) != {"risk", "assessment", "verdict", "evidence_refs"}
            or not _substantive_text(risk.get("risk"), 20, 500)
            or risk["risk"] in risk_names
            or not _substantive_text(risk.get("assessment"), 80, 3000)
            or risk["assessment"] in assessments
            or risk.get("verdict") not in {"NON_MATERIAL", "MATERIAL"}
            or not isinstance(risk.get("evidence_refs"), list)
            or not 1 <= len(risk["evidence_refs"]) <= MAX_REFERENCES
            or any(not _read_covers_reference(
                item, axis=read_axis, reads=reads, binding=binding,
            ) for item in risk["evidence_refs"])
        ):
            raise ReviewExecutionRejected("first-party reviewed risk inadequate")
        risk_names.add(risk["risk"])
        assessments.add(risk["assessment"])
        material_risk = material_risk or risk["verdict"] == "MATERIAL"
    findings = report.get("findings")
    if not isinstance(findings, list) or len(findings) > 32:
        raise ReviewExecutionRejected("first-party findings list invalid")
    finding_ids: set[str] = set()
    unresolved = 0
    for finding in findings:
        if (
            not isinstance(finding, dict)
            or set(finding) != {
                "id", "severity", "verdict", "summary", "evidence_refs",
            }
            or not isinstance(finding.get("id"), str)
            or re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,63}", finding["id"]) is None
            or finding["id"] in finding_ids
            or finding.get("severity") not in {"low", "medium", "high", "critical"}
            or finding.get("verdict") not in {"RESOLVED", "UNRESOLVED"}
            or not _substantive_text(finding.get("summary"), 80, 3000)
            or not isinstance(finding.get("evidence_refs"), list)
            or not 1 <= len(finding["evidence_refs"]) <= MAX_REFERENCES
            or any(not _read_covers_reference(
                item, axis=read_axis, reads=reads, binding=binding,
            ) for item in finding["evidence_refs"])
        ):
            raise ReviewExecutionRejected("first-party finding invalid")
        finding_ids.add(finding["id"])
        unresolved += finding["verdict"] == "UNRESOLVED"
    if (
        (report["verdict"] == "PASS" and (material_risk or unresolved))
        or (report["verdict"] == "REJECT" and not (material_risk and unresolved))
    ):
        raise ReviewExecutionRejected("first-party verdict contradicts material findings")
    return json.loads(_canonical(report))


def _load_first_party_axes(
    session: dict[str, Any], session_root: Path, *,
    reads: list[dict[str, Any]], signers: Path, root_owned_signers: bool,
) -> dict[str, dict[str, Any]]:
    axes_root = session_root / "axes"
    validation_fd = _private_dir(axes_root)
    os.close(validation_fd)
    accepted: dict[str, dict[str, Any]] = {}
    observations: set[str] = set()
    summaries: set[str] = set()
    request_ids = {
        session["start_issuer"]["request_id"],
        *(item["issuer"]["request_id"] for item in reads),
    }
    for path in sorted(axes_root.glob("*.json")):
        axis = path.stem
        if axis not in REQUIRED_AXES:
            raise ReviewExecutionRejected("first-party axis receipt name invalid")
        record = _read_signed_record(
            path, signers=signers, root_owned_signers=root_owned_signers,
            max_bytes=FIRST_PARTY_MAX_AXIS_BYTES,
        )
        issuer = _validate_first_party_issuer(
            record.get("issuer"), expected_tool=FIRST_PARTY_TOOL_SUBMIT,
        )
        if (
            # Old signed axis records remain readable. New records bind the
            # precise read set under the same lock as the signed submission.
            set(record) - {"sealed_read_ids"} != {
                "schema_version", "kind", "session_id", "binding_sha256",
                "axis", "report", "report_sha256", "issuer", "submitted_at_unix",
            }
            or record.get("schema_version") != 1
            or record.get("kind") != FIRST_PARTY_AXIS_KIND
            or record.get("session_id") != session["session_id"]
            or record.get("binding_sha256") != session["binding_sha256"]
            or record.get("axis") != axis
            or _first_party_principal(issuer) != session["issuer_principal"]
            or issuer["request_id"] in request_ids
            or record.get("report_sha256") != _digest(record.get("report"))
            or record.get("report", {}).get("summary") in summaries
            or type(record.get("submitted_at_unix")) is not int
            or not session["created_at_unix"] <= record["submitted_at_unix"] <= session["expires_at_unix"]
        ):
            raise ReviewExecutionRejected("first-party axis receipt invalid or replayed")
        request_ids.add(issuer["request_id"])
        report_reads = reads
        if "sealed_read_ids" in record:
            sealed = record["sealed_read_ids"]
            axis_reads = {
                item["read_id"]: item for item in
                _first_party_report_reads(record["report"], axis, reads)
            }
            if (
                not isinstance(sealed, list)
                or any(
                    not isinstance(read_id, str)
                    or FIRST_PARTY_READ_ID_RE.fullmatch(read_id) is None
                    for read_id in sealed
                )
                or sealed != sorted(set(sealed))
                or any(
                    read_id not in axis_reads
                    or axis_reads[read_id]["observed_at_unix"] > record["submitted_at_unix"]
                    for read_id in sealed
                )
            ):
                raise ReviewExecutionRejected("first-party sealed axis reads invalid")
            report_reads = [axis_reads[read_id] for read_id in sealed]
        elif record["report"].get("reuse_session_reads") is True:
            raise ReviewExecutionRejected("first-party shared reads require a sealed read set")
        report = _validate_first_party_report(
            record["report"], axis=axis, reads=report_reads,
            binding=session["binding"], prior_observations=observations,
        )
        observations.update(report["axis_observations"])
        summaries.add(report["summary"])
        accepted[axis] = record
    return accepted


def finalize_first_party_candidate(
    session_id: str, nonce: str, issuer: dict[str, Any], *,
    root: Path = FIRST_PARTY_REVIEW_ROOT, key: Path = SIGNING_KEY,
    signers: Path = TRUSTED_SIGNERS, root_owned_signers: bool = True,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Seal an authenticated handoff, only after the ordinary five-axis verifier."""
    now = int(time.time()) if now_unix is None else now_unix
    session, session_root = _load_first_party_session(
        session_id, nonce, root=root, signers=signers,
        root_owned_signers=root_owned_signers, now_unix=now, require_fresh=True,
    )
    authenticated = _issuer_matches_session(issuer, session, expected_tool=FIRST_PARTY_TOOL_SUBMIT)
    binding = session["binding"]
    if binding["review_purpose"] != "frozen_candidate":
        raise ReviewExecutionRejected("Candidate finalization requires frozen Candidate")
    axes = verified_first_party_semantic_review_passes(
        binding, repository=Path(session["worktree"]), root=root, signers=signers,
        root_owned_signers=root_owned_signers, now_unix=now,
    )
    record = {
        "schema_version": 1, "kind": "grabowski_first_party_candidate_handoff_v1",
        "binding": binding, "session_id": session_id, "axes": axes,
        "issuer": authenticated, "finalized_at_unix": now,
    }
    lock = _first_party_lock(root)
    try:
        _assert_first_party_source_current(session)
        _write_signed_record(
            session_root / "finalized.json", record, key=key, signers=signers,
            max_bytes=MAX_CANDIDATE_FINALIZED_RECEIPT, atomic=True,
        )
    finally:
        _release_first_party_lock(lock)
    return record


def verified_first_party_candidate_handoff(
    plan: dict[str, Any], *, root: Path = FIRST_PARTY_REVIEW_ROOT,
    signers: Path = TRUSTED_SIGNERS, root_owned_signers: bool = True,
    now_unix: int | None = None,
) -> dict[str, Any]:
    binding, repository, _raw = _assert_plan_source(plan)
    if binding["review_purpose"] != "frozen_candidate":
        raise ReviewExecutionRejected("frozen Candidate handoff required")
    axes = verified_first_party_semantic_review_passes(
        binding, repository=repository, root=root, signers=signers,
        root_owned_signers=root_owned_signers, now_unix=now_unix,
    )
    session_id = next(iter(axes.values()))["provenance"]["session_id"]
    record = _read_signed_record(
        root / "sessions" / session_id / "finalized.json", signers=signers,
        root_owned_signers=root_owned_signers,
        max_bytes=MAX_CANDIDATE_FINALIZED_RECEIPT,
    )
    session = _read_signed_record(
        root / "sessions" / session_id / "session.json", signers=signers,
        root_owned_signers=root_owned_signers,
    )
    if (
        set(record) != {"schema_version", "kind", "binding", "session_id", "axes", "issuer", "finalized_at_unix"}
        or record.get("schema_version") != 1
        or record.get("kind") != "grabowski_first_party_candidate_handoff_v1"
        or record.get("binding") != binding or record.get("session_id") != session_id
        or record.get("axes") != axes
        or type(record.get("finalized_at_unix")) is not int
        or not session["created_at_unix"] <= record["finalized_at_unix"] <= session["expires_at_unix"]
    ):
        raise ReviewExecutionRejected("Candidate signed handoff mismatch")
    _issuer_matches_session(record["issuer"], session, expected_tool=FIRST_PARTY_TOOL_SUBMIT)
    _assert_first_party_source_current(session)
    return {"verdict": "PASS", "findings": []}



def _historical_pr_repository(
    session: dict[str, Any], *, repository: Path | None = None,
    canonical_slug: str | None = None,
) -> Path:
    """Validate immutable PR objects and source identity in the canonical repository."""
    expected = _first_party_binding(session["binding"])
    if expected["review_purpose"] != "pull_request":
        raise ReviewExecutionRejected("historical object proof limited to committed PR")
    slug = canonical_slug or expected["repo"]
    if slug.lower() != expected["repo"].lower():
        raise ReviewExecutionRejected("historical canonical source mismatch")
    from grabowski_self_review_producer import (
        MANAGED_REPOS_ROOT, _managed_repository_identity, _read_command,
    )
    try:
        managed_root = MANAGED_REPOS_ROOT.resolve(strict=True)
        if canonical_slug is None:
            canonical = managed_root / expected["repo"].split("/")[-1]
        else:
            name = slug.split("/")[-1].lower()
            matches = [path for path in managed_root.iterdir() if path.name.lower() == name]
            if len(matches) != 1:
                raise ReviewExecutionRejected("historical canonical source ambiguous or absent")
            canonical = matches[0]
        if repository is not None and repository.resolve(strict=True) != canonical.resolve(strict=True):
            raise ReviewExecutionRejected("historical review repository must be canonical")
        real, observed_slug = _managed_repository_identity(
            canonical, expected_repo=expected["repo"] if canonical_slug is None else None,
        )
        if observed_slug.lower() != expected["repo"].lower():
            raise ReviewExecutionRejected("historical canonical source mismatch")
    except OSError as exc:
        raise ReviewExecutionRejected("historical review repository must be canonical") from exc
    if real != canonical:
        raise ReviewExecutionRejected("historical canonical source mismatch")
    for key in ("base_sha", "head_sha"):
        if _read_command(real, ["cat-file", "-t", expected[key]]).strip() != b"commit":
            raise ReviewExecutionRejected("historical commit absent")
    raw = _read_command(real, ["diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                       "--ignore-submodules=none", "--raw", "--abbrev=40", "-z",
                       expected["base_sha"], expected["head_sha"], "--"], timeout=60)
    if hashlib.sha256(raw).hexdigest() != session["source_raw_diff_sha256"]:
        raise ReviewExecutionRejected("historical raw diff drift")
    if _first_party_changed_paths(real, expected) != session["changed_paths"]:
        raise ReviewExecutionRejected("historical changed paths drift")
    return real

def _historical_pr_source(
    session: dict[str, Any], *, repository: Path | None = None,
    session_root: Path | None = None, signers: Path | None = None,
    root_owned_signers: bool = True,
) -> Path:
    """Revalidate historical signed PR bytes using the canonical Git repository."""
    real = _historical_pr_repository(session, repository=repository)
    _first_party_signed_diff(real, session, session_root=session_root, signers=signers,
                             root_owned_signers=root_owned_signers)
    return real


def _reuse_intervening_material_axes(
    old: dict[str, Any], historical_root: Path, *, since_unix: int,
    signers: Path, root_owned_signers: bool,
) -> dict[str, dict[str, Any]]:
    """Read later same-PR findings only when borrowing previous coverage.

    Sessions with no material-finding history need no old checkout read. For
    signed reports carrying findings, revalidate the actual historical
    source evidence before allowing a later resolution to count.
    """
    if type(old.get("expires_at_unix")) is not int:
        raise ReviewExecutionRejected("first-party coverage historical session time invalid")
    if old["expires_at_unix"] < since_unix:
        return {}
    has_findings = False
    fd = _private_dir(historical_root / "axes")
    try:
        with os.scandir(fd) as entries:
            names = sorted(entry.name for entry in entries if entry.name.endswith(".json"))
    finally:
        os.close(fd)
    for name in names:
        axis = name[:-5]
        if axis not in REQUIRED_AXES:
            raise ReviewExecutionRejected("first-party coverage historical axis invalid")
        record = _read_signed_record(
            historical_root / "axes" / name, signers=signers,
            root_owned_signers=root_owned_signers, max_bytes=FIRST_PARTY_MAX_AXIS_BYTES,
        )
        if (
            record.get("session_id") != old["session_id"]
            or record.get("binding_sha256") != old["binding_sha256"]
            or record.get("axis") != axis
            or type(record.get("submitted_at_unix")) is not int
            or not isinstance(record.get("report"), dict)
            or not isinstance(record["report"].get("findings"), list)
        ):
            raise ReviewExecutionRejected("first-party coverage historical finding identity invalid")
        if record["submitted_at_unix"] >= since_unix and record["report"]["findings"]:
            has_findings = True
    if not has_findings:
        return {}
    historical_repository = _historical_pr_source(
        old, session_root=historical_root, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    reads = _load_first_party_reads(
        old, historical_root, signers=signers,
        root_owned_signers=root_owned_signers, repository=historical_repository,
    )
    axes = _load_first_party_axes(
        old, historical_root, reads=reads, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    return {axis: record for axis, record in axes.items()
            if record["submitted_at_unix"] >= since_unix}


def _assert_prior_first_party_material_findings_resolved(
    session: dict[str, Any], current_axes: dict[str, dict[str, Any]], *,
    root: Path, repository: Path, signers: Path, root_owned_signers: bool,
    reuse_prior_created_at: int | None = None,
) -> None:
    """An unchanged revision cannot discard a signed REJECT by rotating batches.

    A later signed review of the same axis must explicitly resolve each old
    finding by ID and severity, with source-attested evidence and a newer
    submission. Other revisions remain independent. All historical signed
    axes are read, including partial sessions whose REJECT was submitted.
    """
    sessions = root / "sessions"
    # Keep only signed finding identities/timestamps, not entire old reports.
    # This preserves unbounded registry iteration without a second archive.
    legacy_history_only = "canonical_diff_sha256" not in session
    unresolved_latest: dict[tuple[str, str, str], int] = {}
    resolved_latest: dict[tuple[str, str, str], int] = {}
    lock = _first_party_lock(root, read_only=True)
    try:
        decisive = session["binding"]
        fd = _private_dir(sessions)
        try:
            # Stream the registry under the shared lock. Every session signature
            # is verified before revision filtering, without a global size cap.
            with os.scandir(fd) as entries:
                for entry in entries:
                    name = entry.name
                    if ID.fullmatch(name) is None:
                        raise ReviewExecutionRejected("first-party session registry name invalid")
                    if name == session["session_id"]:
                        continue
                    historical_root = sessions / name
                    old = _read_signed_record(
                        historical_root / "session.json", signers=signers,
                        root_owned_signers=root_owned_signers,
                    )
                    if old.get("session_id") != name or old.get("kind") != FIRST_PARTY_SESSION_KIND:
                        raise ReviewExecutionRejected("previous signed session identity invalid")
                    candidate = old.get("binding")
                    if not isinstance(candidate, dict):
                        raise ReviewExecutionRejected("previous signed session binding absent")
                    # Equivalent GitHub diff encodings cannot erase signed
                    # REJECT debt. Exact raw and canonical source digests are
                    # independently verified below before admitting history.
                    revision_fields = (
                        "repo", "pr", "base_sha", "head_sha",
                        "review_purpose", "release_binding",
                    )
                    # GitHub repository names are case-insensitive. Keep the
                    # signed bytes untouched, but never skip a signed REJECT
                    # merely because a caller used another name casing.
                    candidate_repo = candidate.get("repo")
                    decisive_repo = decisive.get("repo")
                    # Authenticate every signed historical record, then
                    # validate its ASCII GitHub slug without applying today's
                    # narrower NEW-session admission list to older sources.
                    # Same-repo signed REJECTs still compare after ASCII lower
                    # (never Unicode casefold, which folds long-s to s).
                    if (
                        not isinstance(candidate_repo, str)
                        or FIRST_PARTY_SIGNED_HISTORY_REPO.fullmatch(candidate_repo) is None
                        or not isinstance(decisive_repo, str)
                        or FIRST_PARTY_ALLOWED_REPO.fullmatch(decisive_repo) is None
                    ):
                        raise ReviewExecutionRejected(
                            "previous signed session repository identity invalid"
                        )
                    if (
                        candidate_repo.lower() != decisive_repo.lower()
                        or any(
                            candidate.get(k) != decisive.get(k)
                            for k in revision_fields if k != "repo"
                        )
                    ):
                        # Full current reads retain the original same-revision
                        # debt policy. Borrowed coverage cannot skip signed
                        # material findings on intervening heads of this PR.
                        if (
                            reuse_prior_created_at is not None
                            and candidate_repo.lower() == decisive_repo.lower()
                            and candidate.get("review_purpose") == "pull_request"
                            and candidate.get("pr") == decisive["pr"]
                            and candidate.get("base_sha") == decisive["base_sha"]
                        ):
                            old_axes = _reuse_intervening_material_axes(
                                old, historical_root, since_unix=reuse_prior_created_at,
                                signers=signers, root_owned_signers=root_owned_signers,
                            )
                            for axis, old_axis in old_axes.items():
                                submitted = old_axis["submitted_at_unix"]
                                for finding in old_axis["report"]["findings"]:
                                    identity = (axis, finding["id"], finding["severity"])
                                    if (old_axis["report"]["verdict"] == "REJECT"
                                            and finding["verdict"] == "UNRESOLVED"):
                                        unresolved_latest[identity] = max(
                                            submitted, unresolved_latest.get(identity, -1),
                                        )
                                    elif finding["verdict"] == "RESOLVED":
                                        resolved_latest[identity] = max(
                                            submitted, resolved_latest.get(identity, -1),
                                        )
                        continue
                    if decisive.get("review_purpose") == "frozen_candidate":
                        # A new signed Test receipt changes the full Candidate
                        # binding but NOT its immutable Writer patch identity.
                        # Compare source identity, never ephemeral Test receipts,
                        # so batch rotation cannot erase a signed REJECT.
                        previous_candidate = candidate.get("candidate_binding")
                        current_candidate = decisive.get("candidate_binding")
                        if (
                            not isinstance(previous_candidate, dict)
                            or not isinstance(current_candidate, dict)
                            or candidate.get("diff_sha256") != decisive.get("diff_sha256")
                            or previous_candidate.get("candidate") != current_candidate.get("candidate")
                            or previous_candidate.get("patch_bytes_sha256")
                            != current_candidate.get("patch_bytes_sha256")
                        ):
                            continue
                    # A legacy/independent review may be dispatched from main.
                    # Verify sources against the original SIGNED review worktree,
                    # never assume that Captain\'s main checkout is the PR head.
                    historical_repository = (
                        Path(old.get("worktree")) if legacy_history_only else repository
                    )
                    if legacy_history_only and not isinstance(old.get("worktree"), str):
                        raise ReviewExecutionRejected("previous signed review worktree invalid")
                    old_binding = _first_party_binding(candidate)
                    historical_pr = legacy_history_only and old_binding["review_purpose"] == "pull_request"
                    if historical_pr:
                        historical_repository = _historical_pr_repository(
                            old, canonical_slug=decisive["repo"],
                        )
                    if "canonical_diff_sha256" not in session:
                        # Check the original signed Git repository spelling,
                        # not a caller-supplied case alias. A frozen Candidate
                        # may rotate its Test receipt without changing the
                        # signed Writer patch: verify the CURRENT Candidate
                        # source while keeping the historical Git origin.
                        source_binding = (
                            {**decisive, "repo": old_binding["repo"]}
                            if old_binding["review_purpose"] == "frozen_candidate"
                            else old_binding
                        )
                        from grabowski_self_review_producer import _current_source

                        session["source_raw_diff_sha256"] = (
                            old["source_raw_diff_sha256"] if historical_pr else
                            _current_source(historical_repository, source_binding)
                        )
                        session["canonical_diff_sha256"] = hashlib.sha256(
                            _first_party_diff(historical_repository, source_binding)
                        ).hexdigest()
                        session["changed_paths"] = _first_party_changed_paths(
                            historical_repository, source_binding,
                        )
                    if (
                        old.get("schema_version") != 1
                        or old.get("binding_sha256") != _digest(old_binding)
                        or old.get("source_raw_diff_sha256") != (
                            _digest(old_binding["candidate_binding"])
                            if old_binding["review_purpose"] == "frozen_candidate"
                            else session["source_raw_diff_sha256"]
                        )
                        or old.get("changed_paths") != session["changed_paths"]
                        or old.get("issuer_principal") != _first_party_principal(
                            _validate_first_party_issuer(
                                old.get("start_issuer"), expected_tool=FIRST_PARTY_TOOL_START,
                            )
                        )
                    ):
                        raise ReviewExecutionRejected("previous same-revision session origin invalid")
                    if old.get("canonical_diff_sha256") != session["canonical_diff_sha256"]:
                        # Historical signed REJECTs may use legitimate older
                        # Git blob index abbreviations. Verify their EXACT old
                        # bytes against the same fixed protected source first.
                        try:
                            _first_party_signed_diff(
                                historical_repository, old,
                                session_root=historical_root, signers=signers,
                                root_owned_signers=root_owned_signers,
                            )
                        except ReviewExecutionRejected:
                            # A signed but never-reviewed PR session may accidentally
                        # bind the *GitHub* patch hash as the local canonical diff.
                        # It carries no review finding or REJECT debt if and only
                        # if its private, authenticated axes directory is empty.
                        # All other identity checks above still apply. Any axis
                        # entry, including a malformed/unsigned one, fails closed.
                            if (
                                old_binding["review_purpose"] == "pull_request"
                                and old.get("canonical_diff_sha256") == old_binding["diff_sha256"]
                            ):
                                # Only an otherwise valid, signed old START
                                # with no source reads or semantic axes is inert.
                                for category in ("axes", "reads"):
                                    evidence_fd = _private_dir(historical_root / category)
                                    try:
                                        with os.scandir(evidence_fd) as entries:
                                            if next(entries, None) is not None:
                                                break
                                    finally:
                                        os.close(evidence_fd)
                                else:
                                    continue
                            raise ReviewExecutionRejected("previous same-revision session origin invalid")
                    old_reads = _load_first_party_reads(
                        old, historical_root, signers=signers,
                        root_owned_signers=root_owned_signers, repository=historical_repository,
                    )
                    old_axes = _load_first_party_axes(
                        old, historical_root, reads=old_reads, signers=signers,
                        root_owned_signers=root_owned_signers,
                    )
                    for axis, old_axis in old_axes.items():
                        submitted = old_axis["submitted_at_unix"]
                        for finding in old_axis["report"]["findings"]:
                            identity = (axis, finding["id"], finding["severity"])
                            if (old_axis["report"]["verdict"] == "REJECT"
                                    and finding["verdict"] == "UNRESOLVED"):
                                unresolved_latest[identity] = max(
                                    submitted, unresolved_latest.get(identity, -1),
                                )
                            elif finding["verdict"] == "RESOLVED":
                                resolved_latest[identity] = max(
                                    submitted, resolved_latest.get(identity, -1),
                                )
            # Every historical session has now been signature/source verified.
            # A later independently signed resolution may clear earlier debt;
            # an earlier resolution cannot cancel a newly signed REJECT.
            # Second-resolution timestamps cannot prove ordering within a tie.
            for identity, rejected_at in unresolved_latest.items():
                axis, finding_id, severity = identity
                current = current_axes.get(axis)
                current_resolves = (
                    current is not None
                    and current["submitted_at_unix"] > rejected_at
                    and any(
                        observed["id"] == finding_id
                        and observed["severity"] == severity
                        and observed["verdict"] == "RESOLVED"
                        for observed in current["report"]["findings"]
                    )
                )
                if not current_resolves and resolved_latest.get(identity, -1) <= rejected_at:
                    raise ReviewExecutionRejected(
                        "previous signed material finding unresolved for same revision"
                    )
        finally:
            os.close(fd)
    finally:
        _release_first_party_lock(lock)


def _assert_no_first_party_reject_for_legacy_review(
    binding: dict[str, Any], *, repository: Path, root: Path,
    signers: Path, root_owned_signers: bool,
) -> None:
    """V2-origin reviews may not sidestep an old signed first-party REJECT."""
    if not (root / "sessions").exists():
        return
    context = {
        "session_id": "",  # No current first-party batch to exempt.
        "binding": _first_party_binding(binding),
    }
    _assert_prior_first_party_material_findings_resolved(
        context, {}, root=root, repository=repository, signers=signers,
        root_owned_signers=root_owned_signers,
    )

def _verified_session_progress(
    session: dict[str, Any], session_root: Path, *, signers: Path, root_owned_signers: bool,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Resume and submission share the same signed evidence under the publication lock."""
    worktree = _assert_first_party_source_current(
        session, session_root=session_root, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    reads = _load_first_party_reads(
        session, session_root, signers=signers,
        root_owned_signers=root_owned_signers, repository=worktree,
    )
    existing = _load_first_party_axes(
        session, session_root, reads=reads, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    return reads, existing


def submit_first_party_axis_review(
    session_id: str, nonce: str, report: dict[str, Any],
    issuer: dict[str, Any], *,
    root: Path = FIRST_PARTY_REVIEW_ROOT,
    key: Path = SIGNING_KEY,
    signers: Path = TRUSTED_SIGNERS,
    root_owned_signers: bool = True,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Persist one immutable model/human-written axis report after real reads."""
    observed_at = int(time.time()) if now_unix is None else now_unix
    session, session_root = _load_first_party_session(
        session_id, nonce, root=root, signers=signers,
        root_owned_signers=root_owned_signers, now_unix=observed_at,
        require_fresh=True,
    )
    authenticated = _issuer_matches_session(
        issuer, session, expected_tool=FIRST_PARTY_TOOL_SUBMIT,
    )
    signers = _allowed_signers(signers, root_owned=root_owned_signers)
    # An invalid prior selector must fail before the immutable current axis
    # is written. The final verifier independently revalidates the proof.
    # Do not hold the exclusive publication lock while verifying history.
    reuse_preflight = None
    if isinstance(report, dict) and "coverage_reuse_batch_id" in report:
        if report.get("axis") != REQUIRED_AXES[0] or report.get("verdict") != "PASS":
            raise ReviewExecutionRejected("first-party coverage reuse selector invalid")
        current_diff = _first_party_signed_diff(
            Path(session["worktree"]), session, session_root=session_root,
            signers=signers, root_owned_signers=root_owned_signers,
        )
        reuse_preflight = _verified_first_party_coverage_reuse(
            session, current_diff, report["coverage_reuse_batch_id"], root=root,
            signers=signers, root_owned_signers=root_owned_signers, now_unix=observed_at,
        )
    lock = _first_party_lock(root)
    try:
        reads, existing = _verified_session_progress(
            session, session_root, signers=signers, root_owned_signers=root_owned_signers,
        )
        axis = report.get("axis") if isinstance(report, dict) else None
        if axis not in REQUIRED_AXES:
            raise ReviewExecutionRejected("first-party submitted axis invalid")
        used = {session["start_issuer"]["request_id"]}
        used.update(row["issuer"]["request_id"] for row in reads)
        used.update(row["issuer"]["request_id"] for row in existing.values())
        if authenticated["request_id"] in used:
            raise ReviewExecutionRejected("first-party axis invocation replayed")
        if axis in existing:
            prior = existing[axis]
            if (session["binding"]["review_purpose"] != "pull_request"
                    or _digest(report) != prior["report_sha256"]):
                raise ReviewExecutionRejected("first-party axis review duplicated")
            # A fresh call may recover a verified decision but cannot replace it.
            checked_at = int(time.time()) if now_unix is None else now_unix
            if not session["created_at_unix"] <= checked_at <= session["expires_at_unix"]:
                raise ReviewExecutionRejected("first-party session expired before readback")
            return {
                **_axis_result(session_id, axis, prior["report"], _digest(prior), len(existing), reuse_preflight),
                "readback_only": True,
            }
        prior_observations = {
            observation
            for item in existing.values()
            for observation in item["report"]["axis_observations"]
        }
        normalized = _validate_first_party_report(
            report, axis=axis, reads=reads, binding=session["binding"],
            prior_observations=prior_observations,
        )
        # A request may wait before acquiring this lock. Record its submission
        # time under the publication lock, rather than at request arrival.
        submitted_at = int(time.time()) if now_unix is None else now_unix
        if not session["created_at_unix"] <= submitted_at <= session["expires_at_unix"]:
            raise ReviewExecutionRejected("first-party session expired before axis publication")
        record = {
            "schema_version": 1, "kind": FIRST_PARTY_AXIS_KIND,
            "session_id": session_id, "binding_sha256": session["binding_sha256"],
            "axis": axis, "report": normalized, "report_sha256": _digest(normalized),
            "issuer": authenticated, "submitted_at_unix": submitted_at,
            # Exact under-lock snapshot. Unix-second timestamps alone cannot
            # distinguish a read made before vs. after this signed submission.
            "sealed_read_ids": sorted(
                item["read_id"] for item in
                _first_party_report_reads(normalized, axis, reads)
            ),
        }
        axis_path = session_root / "axes" / (axis + ".json")
        if axis_path.exists():
            raise ReviewExecutionRejected("first-party axis review duplicated")
        receipt_sha256, _signature_sha256 = _write_signed_record(
            axis_path, record, key=key, signers=signers,
            max_bytes=FIRST_PARTY_MAX_AXIS_BYTES, atomic=True,
        )
    finally:
        _release_first_party_lock(lock)
    return _axis_result(session_id, axis, normalized, receipt_sha256, len(existing) + 1, reuse_preflight)


def _axis_result(
    session_id: str, axis: str, normalized: dict[str, Any], receipt_sha256: str,
    completed: int, reuse_preflight: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "status": "axis_rejected" if normalized["verdict"] == "REJECT" else "axis_accepted",
        "review_session_id": session_id, "axis": axis,
        "axis_receipt_sha256": receipt_sha256,
        "accepted_axis_count": completed,
        "session_complete": completed == len(REQUIRED_AXES),
        "material_findings": sum(
            item["verdict"] == "UNRESOLVED" for item in normalized["findings"]
        ),
        **({"coverage_reuse": {
            "prior_batch_id": reuse_preflight["prior_batch_id"],
            "proof_sha256": _digest(reuse_preflight),
            "identical_file_count": len(reuse_preflight["ranges"]),
            "covered_line_count": sum(last - first + 1 for first, last, _ in reuse_preflight["ranges"]),
        }} if reuse_preflight is not None else {}),
        "does_not_establish": ["technical_task_pass", "Captain_merge", "deployment"],
    }


def _canonical_file_diff_blocks(diff: bytes) -> list[tuple[int, int, bytes]]:
    """Use complete canonical file blocks, never line similarity or file names alone."""
    # Git headers start on literal LF-delimited byte lines. Python splitlines
    # also recognizes Unicode separators inside a changed source line, so it
    # must not be used to discover file boundaries. It remains the existing
    # signed reader's line-number convention for counting coverage.
    starts = [match.start() for match in re.finditer(rb"(?m)^diff --git ", diff)]
    if not starts or starts[0] != 0:
        raise ReviewExecutionRejected("first-party coverage diff lacks canonical file headers")
    result = []
    first = 1
    try:
        for start, end in zip(starts, [*starts[1:], len(diff)], strict=True):
            block = diff[start:end]
            last = first + len(block.decode("utf-8").splitlines(keepends=True)) - 1
            result.append((first, last, block))
            first = last + 1
        if first - 1 != len(diff.decode("utf-8").splitlines(keepends=True)):
            raise ReviewExecutionRejected("first-party coverage diff line identity invalid")
    except UnicodeError as exc:
        raise ReviewExecutionRejected("first-party coverage diff not text") from exc
    return result


def _identical_file_diff_ranges(current: bytes, prior: bytes) -> list[tuple[int, int, str]]:
    """Exact path, mode, full object indexes and patch bytes are all part of a block."""
    previous = {data for _, _, data in _canonical_file_diff_blocks(prior)}
    return [
        (first, last, hashlib.sha256(data).hexdigest())
        for first, last, data in _canonical_file_diff_blocks(current)
        if data in previous
    ]


def _first_party_ranges_complete(ranges: list[tuple[int, int]], line_count: int) -> bool:
    next_unseen = 1
    for first, last in sorted(ranges):
        if first > next_unseen:
            break
        next_unseen = max(next_unseen, last + 1)
        if next_unseen > line_count:
            break
    return next_unseen > line_count



# Only the already established Commonworld copy contract is supported. A
# contract change deliberately falls back to ordinary review, not execution
# of PR-owned generator code. Selector fields are pinned independently of
# unrelated locale evidence (whose changed diff still needs direct review).
_COMMONWORLD_MIRROR_CONTRACT = {
    "scripts/build_page_release_manifest.py": "173848a0794cafae03dd58c6d26f2b632f97ff7c76fa514b5d2e7d226d4e98ee",
    "scripts/locale_registry.py": "c1cff717e9de535ce7467da2ee2c7be7d6ac4f8eff817002abad7f5d9a91c8b0",
    "scripts/public_cache.py": "4da2bd6dd8267e644506ac7284090755e33ad3415c46b9c7caa1d0750e6f0cd7",
    "docs/architecture/release-snapshot-lifecycle.contract.json": "6fda74667864e8ca13ab8519b151e95e3d886428dca83b2f342b5f96b45b3e7b",
}
_COMMONWORLD_MIRROR_REGISTRY = "971082a3f3ccb3e3a05313a4a7758cbb4734383eb0ca24fa3c179ac2c08e80d0"
_COMMONWORLD_LOCALE_CONTRACT = "docs/architecture/locale-release.contract.json"
_COMMONWORLD_MANIFEST = "assets/commonworld-page-builds.json"
_COMMONWORLD_MIRROR_TREES = ("assets", "catalog", "contracts/commonworld", ".well-known")


def _mirror_require(condition: bool, detail: str) -> None:
    if not condition:
        raise ReviewExecutionRejected("first-party generated mirror: " + detail)


def _mirror_git_tree(repository: Path, revision: str) -> dict[str, tuple[str, str, str]]:
    raw = _git_read(
        repository, ["ls-tree", "-r", "--full-tree", "-z", revision],
        maximum=FIRST_PARTY_MAX_DIFF_BYTES,
    )
    _mirror_require(raw.endswith(b"\0"), "incomplete Git tree")
    entries = {}
    try:
        for record in raw[:-1].split(b"\0"):
            meta, name = record.split(b"\t", 1)
            mode, kind, oid = meta.decode("ascii").split()
            path = name.decode("utf-8")
            _mirror_require(path not in entries, "duplicate Git path")
            _mirror_require(
                re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", oid) is not None,
                "invalid Git object identity",
            )
            entries[path] = (mode, kind, oid)
    except (UnicodeError, ValueError) as exc:
        raise ReviewExecutionRejected("first-party generated mirror: malformed Git tree") from exc
    return entries


def _mirror_regular_paths(entries: dict[str, tuple[str, str, str]]) -> None:
    _mirror_require(0 < len(entries) <= 4096, "file inventory over budget")
    _mirror_require(all(
        mode in ("100644", "100755") and kind == "blob"
        and re.fullmatch(r"[A-Za-z0-9._/-]+", path) is not None
        and all(part not in ("", ".", "..") for part in path.split("/"))
        for path, (mode, kind, _) in entries.items()
    ), "non-regular or ambiguous snapshot path")


def _mirror_blob_batch(
    repository: Path, entries: dict[str, tuple[str, str, str]],
) -> dict[str, bytes]:
    _mirror_regular_paths(entries)
    ids = sorted({entry[2] for entry in entries.values()})
    query = ("\n".join(ids) + "\n").encode("ascii")
    # Check sizes before asking Git to materialize the content. The object IDs
    # are immutable; the second pass still verifies every byte and digest.
    inventory = _git_read(
        repository, ["cat-file", "--batch-check"], maximum=1024 * 1024,
        input_data=query,
    ).splitlines()
    _mirror_require(len(inventory) == len(ids), "incomplete blob inventory")
    total = 0
    for oid, row in zip(ids, inventory, strict=True):
        fields = row.split(b" ")
        _mirror_require(
            len(fields) == 3 and fields[:2] == [oid.encode(), b"blob"]
            and re.fullmatch(rb"[0-9]{1,9}", fields[2]) is not None,
            "wrong Git blob inventory",
        )
        size = int(fields[2])
        _mirror_require(size <= MAX_SOURCE_BLOB, "blob over budget")
        total += size + len(row) + 2
    _mirror_require(total <= FIRST_PARTY_MAX_DIFF_BYTES, "blob inventory over budget")
    raw = _git_read(
        repository, ["cat-file", "--batch"], maximum=FIRST_PARTY_MAX_DIFF_BYTES,
        timeout=60, input_data=query,
    )
    blobs = {}
    cursor = 0
    for oid in ids:
        end = raw.find(b"\n", cursor)
        _mirror_require(end >= cursor, "missing Git blob header")
        fields = raw[cursor:end].split(b" ")
        _mirror_require(
            len(fields) == 3 and fields[:2] == [oid.encode(), b"blob"]
            and re.fullmatch(rb"[0-9]{1,9}", fields[2]) is not None,
            "wrong Git blob header",
        )
        size = int(fields[2])
        _mirror_require(size <= MAX_SOURCE_BLOB, "blob over budget")
        data = raw[end + 1:end + 1 + size]
        cursor = end + 1 + size
        _mirror_require(len(data) == size and raw[cursor:cursor + 1] == b"\n", "truncated Git blob")
        cursor += 1
        material = b"blob " + str(size).encode() + b"\0" + data
        digest = hashlib.sha1(material, usedforsecurity=False) if len(oid) == 40 else hashlib.sha256(material)
        _mirror_require(digest.hexdigest() == oid, "Git blob hash differs")
        blobs[oid] = data
    _mirror_require(cursor == len(raw), "extra Git blob output")
    return blobs


def _mirror_contract(
    repository: Path, revision: str, tree: dict[str, tuple[str, str, str]],
) -> tuple[set[str], dict[str, tuple[str, str, str]]]:
    required = {*_COMMONWORLD_MIRROR_CONTRACT, _COMMONWORLD_LOCALE_CONTRACT}
    _mirror_require(required <= tree.keys(), "copy contract absent")
    entries = {path: tree[path] for path in required}
    blobs = _mirror_blob_batch(repository, entries)
    for path, digest in _COMMONWORLD_MIRROR_CONTRACT.items():
        _mirror_require(
            hashlib.sha256(blobs[entries[path][2]]).hexdigest() == digest,
            "untrusted or changed copy contract",
        )
    registry = json.loads(blobs[entries[_COMMONWORLD_LOCALE_CONTRACT][2]])["locale_registry"]
    # Evidence digests rotate with releases, but cannot select new pages.
    # Preserve the entire remaining registry (including evidence paths); the
    # actual contract blob and its changed diff remain bound and directly read.
    _mirror_require(isinstance(registry, dict), "invalid locale selector")
    selector = {}
    for locale, item in registry.items():
        _mirror_require(isinstance(item, dict), "invalid locale selector")
        if "release_evidence" in item:
            evidence = item["release_evidence"]
            _mirror_require(
                isinstance(evidence, dict) and set(evidence) == {"path", "sha256"}
                and isinstance(evidence["sha256"], str)
                and re.fullmatch(r"[a-f0-9]{64}", evidence["sha256"]) is not None,
                "invalid locale release evidence digest",
            )
            item = {**item, "release_evidence": {**evidence, "sha256": "0"*64}}
        selector[locale] = item
    _mirror_require(_digest(selector) == _COMMONWORLD_MIRROR_REGISTRY, "changed locale selector")
    pages = {
        item["surface_files"][surface]
        for item in registry.values() if item["status"] in ("released", "candidate")
        for surface in ("index", "method", "proposal")
    }
    _mirror_require(bool(pages) and all(re.fullmatch(r"[A-Za-z0-9.-]+\.html", p) for p in pages), "invalid page selector")
    return pages, entries


def _mirror_selected_sources(
    tree: dict[str, tuple[str, str, str]], pages: set[str],
) -> dict[str, tuple[str, str, str]]:
    root_files = pages | {"index.css", "LICENSE", "LICENSE-DATA.md"}
    _mirror_require(root_files <= tree.keys(), "missing root source")
    for prefix in _COMMONWORLD_MIRROR_TREES:
        _mirror_require(
            prefix not in tree and any(path.startswith(prefix + "/") for path in tree),
            "missing or non-directory source tree",
        )
    selected = {
        path: entry for path, entry in tree.items()
        if path in root_files or any(path.startswith(prefix + "/") for prefix in _COMMONWORLD_MIRROR_TREES)
    }
    _mirror_regular_paths(selected)
    _mirror_require(_COMMONWORLD_MANIFEST in selected, "missing release manifest")
    return selected


def _mirror_release_id_and_manifest(
    repository: Path, tree: dict[str, tuple[str, str, str]],
    selected: dict[str, tuple[str, str, str]], pages: set[str], release: str,
) -> dict[str, Any]:
    _mirror_require("404.html" in tree, "missing release probe")
    blobs = _mirror_blob_batch(repository, {**selected, "404.html": tree["404.html"]})
    manifest_bytes = blobs[selected[_COMMONWORLD_MANIFEST][2]]
    manifest = json.loads(manifest_bytes)
    _mirror_require(
        isinstance(manifest, dict) and set(manifest) == {"kind", "schema_version", "release_id", "pages"}
        and manifest["kind"] == "commonworld.release_manifest" and type(manifest["schema_version"]) is int
        and manifest["schema_version"] == 2 and manifest["release_id"] == release
        and isinstance(manifest["pages"], dict) and set(manifest["pages"]) == pages
        and manifest_bytes == _canonical(manifest) + b"\n",
        "manifest identity differs",
    )
    release_digest = hashlib.sha256(b"commonworld.release_snapshot.v1\0")
    release_pattern = rb'<meta name="commonworld-release" content="([a-f0-9]{20})" />'
    base_pattern = rb'<base href="/releases/([a-f0-9]{20})/" />'
    build_pattern = rb'<meta name="commonworld-page-build" content="([a-f0-9]{16})" />'
    for path, entry in sorted(selected.items()):
        if path == _COMMONWORLD_MANIFEST:
            continue
        data = blobs[entry[2]]
        if path in pages:
            _mirror_require(
                re.findall(rb'<meta name="commonworld-page" content="([^"]+)" />', data) == [path.encode()]
                and re.findall(release_pattern, data) == [release.encode()]
                and re.findall(base_pattern, data) == [release.encode()],
                "page release or base identity differs",
            )
            data = re.sub(release_pattern, b'<meta name="commonworld-release" content="' + b"0" * 20 + b'" />', data)
            data = re.sub(base_pattern, b'<base href="/releases/' + b"0" * 20 + b'/" />', data)
            builds = re.findall(build_pattern, data)
            normalized = re.sub(build_pattern, b'<meta name="commonworld-page-build" content="' + b"0" * 16 + b'" />', data)
            build = hashlib.sha256(normalized).hexdigest()[:16]
            _mirror_require(builds == [build.encode()] and manifest["pages"][path] == build, "page build differs")
        encoded = path.encode("utf-8")
        release_digest.update(len(encoded).to_bytes(4, "big") + encoded)
        release_digest.update(len(data).to_bytes(8, "big") + data)
    _mirror_require(release_digest.hexdigest()[:20] == release, "content-addressed release differs")
    probe = blobs[tree["404.html"][2]]
    marker = b"<!-- commonworld-release-manifest:" + _canonical(manifest) + b" -->"
    _mirror_require(probe.count(marker) == 1 and probe.count(b"<!-- commonworld-release-manifest:") == 1, "release probe differs")
    return {"manifest_blob": selected[_COMMONWORLD_MANIFEST][2], "probe_blob": tree["404.html"][2],
            "release_sha256": release_digest.hexdigest()}


def _verified_generated_mirror_coverage(
    repository: Path, session: dict[str, Any], diff: bytes,
    direct_ranges: list[tuple[int, int]],
) -> dict[str, Any]:
    """Derive coverage, never accept caller ranges or execute candidate generators.

    All non-mirror changes and all historic output bytes that differ from the
    current canonical source remain directly reviewed. Unchanged canonical
    files inherit the ordinary base context; changed canonical files require
    their complete direct diff. The signed opt-in also commits the reviewer to
    reviewing the snapshot URL context, not merely the copied bytes.
    """
    binding = session["binding"]
    _mirror_require(
        binding["repo"].lower() == "heimgewebe/commonworld" and binding["review_purpose"] == "pull_request",
        "unsupported repository or purpose",
    )
    _mirror_require(
        _digest(binding) == session["binding_sha256"]
        and hashlib.sha256(diff).hexdigest() == session["canonical_diff_sha256"],
        "source binding differs",
    )
    base, head = binding["base_sha"], binding["head_sha"]
    trees = {rev: _mirror_git_tree(repository, rev) for rev in (base, head)}
    base_tree, head_tree = trees[base], trees[head]
    try:
        pages, base_contract = _mirror_contract(repository, base, base_tree)
        head_pages, head_contract = _mirror_contract(repository, head, head_tree)
        _mirror_require(pages == head_pages, "selector drift")
        current = _mirror_selected_sources(head_tree, pages)
        changed = set(session["changed_paths"])
        releases = sorted({
            match.group(1) for path in changed
            if (match := re.fullmatch(r"releases/([a-f0-9]{20})/.+", path))
        })
        _mirror_require(0 < len(releases) <= 4, "release inventory over budget")
        # No discovery from the working directory or a caller-provided commit.
        history = _git_read(repository, ["rev-list", "--topo-order", "--ancestry-path", "--max-count=17", base + ".." + head],
                            maximum=4096).decode("ascii").splitlines()
        _mirror_require(head in history and len(history) <= 16, "ancestry inventory over budget or incomplete")
        manifests = {}
        for revision in history:
            raw = _git_read(repository, ["show", revision + ":" + _COMMONWORLD_MANIFEST], maximum=MAX_SOURCE_BLOB)
            selected_id = json.loads(raw)["release_id"]
            manifests.setdefault(selected_id, []).append(revision)
        blocks = _canonical_file_diff_blocks(diff)
        by_header = {data.split(b"\n", 1)[0]: (first, last, data) for first, last, data in blocks}
        _mirror_require(len(by_header) == len(blocks), "duplicate diff headers")

        def block(path: str) -> tuple[int, int, bytes] | None:
            encoded = path.encode("utf-8")
            return by_header.get(b"diff --git a/" + encoded + b" b/" + encoded)

        def covered(item: tuple[int, int, bytes] | None) -> bool:
            return item is not None and _first_party_ranges_complete(
                [(max(first, item[0]) - item[0] + 1, min(last, item[1]) - item[0] + 1)
                 for first, last in direct_ranges if first <= item[1] and last >= item[0]],
                item[1] - item[0] + 1,
            )

        inherited = []
        proofs = []
        for release in releases:
            prefix = "releases/" + release + "/"
            _mirror_require(not any(path == prefix[:-1] or path.startswith(prefix) for path in base_tree),
                            "existing release changed")
            output = {path[len(prefix):]: entry for path, entry in head_tree.items() if path.startswith(prefix)}
            _mirror_regular_paths(output)
            _mirror_require({prefix + path for path in output} == {path for path in changed if path.startswith(prefix)},
                            "incomplete added snapshot diff")
            candidates = manifests.get(release, [])
            _mirror_require(bool(candidates), "release not selected by a bound ancestor")
            # HEAD first; otherwise select the nearest deterministic ancestor
            # from the bounded native history. Never infer historical coverage
            # from an output's name or from equal bytes in an unrelated file.
            revision = head if head in candidates else candidates[0]
            if revision not in trees:
                trees[revision] = _mirror_git_tree(repository, revision)
            source_tree = trees[revision]
            source_pages, contract = _mirror_contract(repository, revision, source_tree)
            _mirror_require(source_pages == pages, "historic selector differs")
            selected = _mirror_selected_sources(source_tree, pages)
            _mirror_require(
                selected == output and selected == {
                    path[len(prefix):]: entry for path, entry in source_tree.items() if path.startswith(prefix)
                }, "complete source/output path, blob or mode mapping differs",
            )
            release_proof = _mirror_release_id_and_manifest(repository, source_tree, selected, pages, release)
            for path, entry in sorted(selected.items()):
                out_block = block(prefix + path)
                _mirror_require(out_block is not None, "snapshot file diff missing")
                # Historic variants that differ in HEAD are never inherited.
                # Their actual output block must be read as part of the review.
                if current.get(path) != entry:
                    continue
                if base_tree.get(path) != entry:
                    _mirror_require(path in changed and covered(block(path)), "canonical source not directly covered")
                if not covered(out_block):
                    first, last, data = out_block
                    inherited.append((first, last, hashlib.sha256(data).hexdigest()))
            proofs.append({"release": release, "source_revision": revision,
                           "contract": contract, "file_count": len(output),
                           "mapping_sha256": _digest(sorted((path, *entry) for path, entry in selected.items())),
                           **release_proof})
        _mirror_require(bool(inherited), "no additional verified coverage")
        _mirror_require(
            _first_party_ranges_complete([*direct_ranges, *((a, b) for a, b, _ in inherited)],
                                         len(diff.decode("utf-8").splitlines(keepends=True))),
            "non-mirror or distinct historical diff coverage incomplete",
        )
    except (KeyError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReviewExecutionRejected("first-party generated mirror: invalid contract or manifest") from exc
    return {"schema_version": 1, "kind": "first_party_commonworld_generated_mirror_v1",
            "current_binding_sha256": session["binding_sha256"], "current_diff_sha256": session["canonical_diff_sha256"],
            "base_contract": base_contract, "head_contract": head_contract,
            "releases": proofs, "ranges": sorted(inherited)}


def _verified_first_party_coverage_reuse(
    session: dict[str, Any], current_diff: bytes, prior_batch_id: str, *,
    root: Path, signers: Path, root_owned_signers: bool, now_unix: int,
) -> dict[str, Any]:
    """Verify the entire selected earlier review through the ordinary verifier.

    A batch ID is only a selector. No caller-provided range, digest, verdict or
    source equivalence is accepted. For the first version, inherit only from
    a complete directly read review, not a recursive chain of reuse proofs.
    """
    binding = session["binding"]
    if (
        binding["review_purpose"] != "pull_request"
        or not isinstance(prior_batch_id, str) or ID.fullmatch(prior_batch_id) is None
        or prior_batch_id == binding["review_batch_id"]
    ):
        raise ReviewExecutionRejected("first-party coverage reuse selector invalid")
    index_path = root / "batches" / (prior_batch_id + ".json")
    try:
        fd = _private_dir(index_path.parent)
        try:
            index = _json_record(_private_read(fd, index_path.name, limit=4096))
        finally:
            os.close(fd)
        prior, prior_root = _load_first_party_session_record(
            index.get("session_id"), root=root, signers=signers,
            root_owned_signers=root_owned_signers, now_unix=now_unix, require_fresh=False,
        )
    except FileNotFoundError as exc:
        raise ReviewExecutionRejected("first-party coverage prior review absent") from exc
    old = prior["binding"]
    if (
        old["review_batch_id"] != prior_batch_id
        or old["review_purpose"] != "pull_request"
        or old["repo"].lower() != binding["repo"].lower()
        or old["pr"] != binding["pr"]
        or old["base_sha"] != binding["base_sha"]
        or prior["created_at_unix"] >= session["created_at_unix"]
    ):
        raise ReviewExecutionRejected("first-party coverage prior crossed PR/base or time")
    # The previous review must already have been complete before this session
    # started. Later receipts cannot retroactively become inherited evidence.
    for axis in REQUIRED_AXES:
        try:
            old_axis = _read_signed_record(
                prior_root / "axes" / (axis + ".json"), signers=signers,
                root_owned_signers=root_owned_signers, max_bytes=FIRST_PARTY_MAX_AXIS_BYTES,
            )
        except FileNotFoundError as exc:
            raise ReviewExecutionRejected("first-party coverage prior review incomplete") from exc
        if (
            type(old_axis.get("submitted_at_unix")) is not int
            or old_axis["submitted_at_unix"] > session["created_at_unix"]
        ):
            raise ReviewExecutionRejected("first-party coverage prior review not earlier")
    prior_verified = verified_first_party_semantic_review_passes(
        old, repository=None, root=root, signers=signers,
        root_owned_signers=root_owned_signers, now_unix=now_unix,
        allow_coverage_reuse=False, historical_objects=True,
    )
    prior_repository = _historical_pr_source(
        prior, session_root=prior_root, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    prior_diff = _first_party_signed_diff(
        prior_repository, prior, session_root=prior_root,
        signers=signers, root_owned_signers=root_owned_signers,
    )
    ranges = _identical_file_diff_ranges(current_diff, prior_diff)
    if not ranges:
        raise ReviewExecutionRejected("first-party coverage prior has no identical file blocks")
    return {
        "schema_version": 1, "kind": "first_party_exact_coverage_reuse_v1",
        "current_binding_sha256": session["binding_sha256"],
        "current_diff_sha256": session["canonical_diff_sha256"],
        "prior_batch_id": prior_batch_id,
        "prior_session_id": prior["session_id"],
        "prior_created_at_unix": prior["created_at_unix"],
        "prior_binding_sha256": prior["binding_sha256"],
        "prior_diff_sha256": prior["canonical_diff_sha256"],
        "prior_verified_sha256": _digest(prior_verified),
        "ranges": [list(item) for item in ranges],
    }


@_scoped_signature_verification
def verified_first_party_semantic_review_passes(
    binding: dict[str, Any], *, repository: Path | None,
    root: Path = FIRST_PARTY_REVIEW_ROOT,
    signers: Path = TRUSTED_SIGNERS,
    root_owned_signers: bool = True,
    now_unix: int | None = None,
    axes_to_review: tuple[str, ...] = REQUIRED_AXES,
    legacy_seal_cutoff_unix: int | None = None,
    allow_coverage_reuse: bool = True,
    historical_objects: bool = False,
) -> dict[str, dict[str, Any]]:
    """Verify all current axes and complete direct or exact inherited diff coverage.

    Historical object verification is limited to previously signed committed
    PR material. Live session admission, source reads and sealing retain the
    original strict checkout check.
    """
    if legacy_seal_cutoff_unix is not None and (
        type(legacy_seal_cutoff_unix) is not int or legacy_seal_cutoff_unix < 0
    ):
        raise ReviewExecutionRejected("first-party legacy audit cutoff invalid")
    expected = _first_party_binding(binding)
    if axes_to_review != REQUIRED_AXES:
        raise ReviewExecutionRejected("first-party semantic method scope invalid")
    index_path = root / "batches" / (expected["review_batch_id"] + ".json")
    try:
        parent_fd = _private_dir(index_path.parent)
        try:
            index = _json_record(_private_read(parent_fd, index_path.name, limit=4096))
        finally:
            os.close(parent_fd)
    except FileNotFoundError as exc:
        raise FirstPartyReviewAbsent("first-party semantic review session absent") from exc
    if (
        set(index) != {
            "schema_version", "kind", "review_batch_id", "session_id",
            "binding_sha256", "session_receipt_sha256", "session_signature_sha256",
        }
        or index.get("schema_version") != 1
        or index.get("kind") != "grabowski_first_party_review_batch_index_v1"
        or index.get("review_batch_id") != expected["review_batch_id"]
        or index.get("binding_sha256") != _digest(expected)
        or not isinstance(index.get("session_id"), str)
        or ID.fullmatch(index["session_id"]) is None
        or not isinstance(index.get("session_receipt_sha256"), str)
        or SHA256.fullmatch(index["session_receipt_sha256"]) is None
        or not isinstance(index.get("session_signature_sha256"), str)
        or SHA256.fullmatch(index["session_signature_sha256"]) is None
    ):
        raise ReviewExecutionRejected("first-party batch index invalid")
    session_id = index["session_id"]
    session_path = root / "sessions" / session_id / "session.json"
    session = _read_signed_record(
        session_path, signers=signers, root_owned_signers=root_owned_signers,
    )
    start_issuer = _validate_first_party_issuer(
        session.get("start_issuer"), expected_tool=FIRST_PARTY_TOOL_START,
    )
    if (
        set(session) != {
            "schema_version", "kind", "session_id", "session_nonce_sha256",
            "binding", "binding_sha256", "worktree", "source_raw_diff_sha256",
            "canonical_diff_sha256", "changed_paths", "issuer_principal",
            "start_issuer", "created_at_unix", "expires_at_unix",
        }
        or session.get("schema_version") != 1
        or session.get("kind") != FIRST_PARTY_SESSION_KIND
        or session.get("binding") != expected
        or session.get("binding_sha256") != _digest(expected)
        or session.get("session_id") != session_id
        or not isinstance(session.get("session_nonce_sha256"), str)
        or SHA256.fullmatch(session["session_nonce_sha256"]) is None
        or not isinstance(session.get("source_raw_diff_sha256"), str)
        or SHA256.fullmatch(session["source_raw_diff_sha256"]) is None
        or not isinstance(session.get("canonical_diff_sha256"), str)
        or SHA256.fullmatch(session["canonical_diff_sha256"]) is None
        or not isinstance(session.get("worktree"), str)
        or not session["worktree"].startswith("/")
        or ".." in Path(session["worktree"]).parts
        or session.get("issuer_principal") != _first_party_principal(start_issuer)
        or type(session.get("created_at_unix")) is not int
        or type(session.get("expires_at_unix")) is not int
        or session["expires_at_unix"] - session["created_at_unix"]
        != FIRST_PARTY_SESSION_TTL_SECONDS
    ):
        raise ReviewExecutionRejected("first-party session crossed review binding")
    from grabowski_self_review_producer import (
        _current_source, _managed_repository_identity,
    )
    if historical_objects:
        repository = _historical_pr_source(
            session, repository=repository, session_root=session_path.parent,
            signers=signers, root_owned_signers=root_owned_signers,
        )
    else:
        session_repository, _session_slug = _managed_repository_identity(
            Path(session["worktree"]), expected_repo=expected["repo"],
        )
        if repository is not None:
            supplied_repository, _supplied_slug = _managed_repository_identity(
                repository, expected_repo=expected["repo"],
            )
            if supplied_repository != session_repository:
                raise ReviewExecutionRejected("first-party repository crossed review session")
        repository = session_repository
        if _current_source(
            repository, expected, committed_pr_objects=True,
        ) != session["source_raw_diff_sha256"]:
            raise ReviewExecutionRejected("first-party verified source identity changed")
    material = _canonical(session)
    parent_fd = _private_dir(session_path.parent)
    try:
        signature = _private_read(parent_fd, "session.sig", limit=16384)
    finally:
        os.close(parent_fd)
    if (
        hashlib.sha256(material).hexdigest() != index["session_receipt_sha256"]
        or hashlib.sha256(signature).hexdigest() != index["session_signature_sha256"]
    ):
        raise ReviewExecutionRejected("first-party indexed session bytes changed")
    diff = _first_party_signed_diff(
        repository, session, session_root=session_path.parent,
        signers=signers, root_owned_signers=root_owned_signers,
    )
    observed_at = int(time.time()) if now_unix is None else now_unix
    # Session expiry prevents new source reads/submissions, not the later
    # verification of completed signed reviews. Signed timestamps of all
    # source reads and axis reports remain bounded by that original window.
    if type(observed_at) is not int or observed_at < session["created_at_unix"]:
        raise ReviewExecutionRejected("first-party review verification time invalid")
    session_root = session_path.parent
    reads = _load_first_party_reads(
        session, session_root, signers=signers,
        root_owned_signers=root_owned_signers, repository=repository,
    )
    axes = _load_first_party_axes(
        session, session_root, reads=reads, signers=signers,
        root_owned_signers=root_owned_signers,
    )
    if set(axes) != set(axes_to_review):
        raise ReviewExecutionRejected("first-party semantic axis coverage incomplete")
    # A late signed read remains integrity-checked, but cannot fill a missing
    # canonical diff range after the axis verdict has already been signed.
    # New axes pin exact read IDs. Historic axes have only signed timestamps;
    # their audited cutoff is retained for legacy receipt verification.
    bound_axis_reads: dict[str, list[dict[str, Any]]] = {}
    for axis, record in axes.items():
        sealed_ids = record.get("sealed_read_ids")
        if sealed_ids is not None:
            ids = set(sealed_ids)
            bound_axis_reads[axis] = [item for item in reads if item["read_id"] in ids]
        else:
            cutoff = (
                legacy_seal_cutoff_unix
                if legacy_seal_cutoff_unix is not None
                else record["submitted_at_unix"]
            )
            bound_axis_reads[axis] = [
                item for item in reads
                if item["axis"] == axis and item["observed_at_unix"] <= cutoff
            ]
    bound_read_ids = {
        item["read_id"] for selected in bound_axis_reads.values() for item in selected
    }
    bound_diff_ranges = [
        (item["start_line"], item["end_line"]) for item in reads
        if item["read_kind"] == "diff" and item["read_id"] in bound_read_ids
    ]
    try:
        diff_line_count = len(diff.decode("utf-8").splitlines(keepends=True))
    except UnicodeError as exc:
        raise ReviewExecutionRejected("first-party canonical diff not text") from exc
    reuse_proof = None
    mirror_proof = None
    if not _first_party_ranges_complete(bound_diff_ranges, diff_line_count):
        prior_batch_id = axes[REQUIRED_AXES[0]]["report"].get("coverage_reuse_batch_id")
        if allow_coverage_reuse and prior_batch_id is not None:
            reuse_proof = _verified_first_party_coverage_reuse(
                session, diff, prior_batch_id, root=root, signers=signers,
                root_owned_signers=root_owned_signers, now_unix=observed_at,
            )
            bound_diff_ranges.extend((first, last) for first, last, _ in reuse_proof["ranges"])
        if (
            allow_coverage_reuse
            and axes[REQUIRED_AXES[0]]["report"].get("generated_mirror_coverage") is True
            and not _first_party_ranges_complete(bound_diff_ranges, diff_line_count)
        ):
            mirror_proof = _verified_generated_mirror_coverage(repository, session, diff, bound_diff_ranges)
            bound_diff_ranges.extend((first, last) for first, last, _ in mirror_proof["ranges"])
        if not _first_party_ranges_complete(bound_diff_ranges, diff_line_count):
            raise ReviewExecutionRejected("first-party canonical diff coverage incomplete")
    _assert_prior_first_party_material_findings_resolved(
        session, axes, root=root, repository=repository,
        signers=signers, root_owned_signers=root_owned_signers,
        reuse_prior_created_at=(
            reuse_proof["prior_created_at_unix"] if reuse_proof is not None else None
        ),
    )
    accepted: dict[str, dict[str, Any]] = {}
    for sequence, axis in enumerate(axes_to_review, start=1):
        record = axes[axis]
        report = record["report"]
        if (
            report["verdict"] != "PASS"
            or any(item["verdict"] == "MATERIAL" for item in report["reviewed_risks"])
            or any(item["verdict"] == "UNRESOLVED" for item in report["findings"])
        ):
            raise ReviewExecutionRejected("first-party semantic material finding unresolved")
        phase = {
            "n": sequence, "axis": axis, "summary": report["summary"],
            "evidence_refs": report["evidence_refs"], "material_findings": 0,
        }
        sealed_ids = (
            set(record["sealed_read_ids"]) if "sealed_read_ids" in record
            else None  # Legacy signed records lack an immutable read-ID list.
        )
        if (
            sealed_ids is None and legacy_seal_cutoff_unix is not None
            and legacy_seal_cutoff_unix < record["submitted_at_unix"]
        ):
            raise ReviewExecutionRejected("legacy audit predates signed axis submission")
        accepted[axis] = {
            "phase": phase,
            "provenance_kind": "first_party_authenticated_controller",
            "provenance": {
                "session_id": session_id,
                "session_receipt_sha256": index["session_receipt_sha256"],
                "issuer_principal_sha256": _digest(session["issuer_principal"]),
                "axis_receipt_sha256": hashlib.sha256(_canonical(record)).hexdigest(),
                "axis_report_sha256": record["report_sha256"],
                # Bind the source-read provenance to the signed axis
                # submission. Later authenticated replay reads must remain
                # integrity-checked but cannot alter an immutable PASS audit.
                "source_reads_sha256": _digest(sorted(
                    item["data_sha256"] for item in bound_axis_reads[axis]
                )),
                "canonical_diff_sha256": session["canonical_diff_sha256"],
                **({
                    "coverage_reuse_batch_id": reuse_proof["prior_batch_id"],
                    "coverage_reuse_sha256": _digest(reuse_proof),
                } if reuse_proof is not None else {}),
                **({"generated_mirror_coverage_sha256": _digest(mirror_proof)}
                   if mirror_proof is not None else {}),
            },
        }
    if historical_objects:
        _historical_pr_source(
            session, repository=repository, session_root=session_root,
            signers=signers, root_owned_signers=root_owned_signers,
        )
    else:
        _assert_first_party_source_current(
            session, session_root=session_root, signers=signers,
            root_owned_signers=root_owned_signers,
        )
    return accepted




def _verified_provider_semantic_bytes(
    receipt: dict[str, Any], raw: bytes, *,
    provider_family: str, binding: dict[str, Any],
) -> bytes:
    """Reparse actual provider trace, never a caller-authored normalized claim.

    The model's stdout is a Claude success envelope, a Grok event stream or
    directly emitted JSON. All three are separately origin-bound by V2 role
    reconciliation; only the verified complete document enters the producer.
    """
    from grabowski_agent_role import (
        CLAUDE_REVIEW_JSON_CONTRACT,
        GROK_REVIEW_STREAM_CONTRACT,
        _extract_claude_review_document,
        _extract_grok_stream_review_document,
    )
    if provider_family == "anthropic":
        if (
            receipt.get("review_provider_contract") != CLAUDE_REVIEW_JSON_CONTRACT
            or receipt.get("review_provider_stream_contract") is not None
        ):
            raise ReviewExecutionRejected("semantic V2 Claude provider contract missing")
        document, error, metadata = _extract_claude_review_document(raw)
    elif provider_family == "xai":
        if (
            receipt.get("review_provider_stream_contract") != GROK_REVIEW_STREAM_CONTRACT
            or receipt.get("review_provider_contract") is not None
        ):
            raise ReviewExecutionRejected("semantic V2 Grok provider contract missing")
        document, error, metadata = _extract_grok_stream_review_document(
            raw, expected_head=binding["head_sha"],
            expected_base_head=binding["base_sha"],
        )
    else:
        if (
            receipt.get("review_provider_contract") is not None
            or receipt.get("review_provider_stream_contract") is not None
        ):
            raise ReviewExecutionRejected("semantic V2 provider contract mismatched")
        # Other cataloged V2 reviewer roles emit direct JSON. Their frozen
        # command, output SHA, read-only sandbox and origin remain mandatory.
        return raw
    if error is not None or document is None:
        raise ReviewExecutionRejected("semantic V2 provider output not authentic")
    if any(receipt.get(k) != v for k, v in metadata.items()):
        raise ReviewExecutionRejected("semantic V2 provider metadata altered")
    if (
        receipt.get("review_document_bytes") != len(document)
        or receipt.get("review_document_sha256") != hashlib.sha256(document).hexdigest()
        or receipt.get("review_document_normalizations") != []
        or receipt.get("review_findings_normalized") is not False
    ):
        raise ReviewExecutionRejected("semantic V2 provider review document digest drift")
    return document


def _unique_semantic_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Never let duplicate JSON keys hide REJECTs or wrong revision bindings."""
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ReviewExecutionRejected("duplicate semantic V2 JSON field")
        result[name] = value
    return result


def _verified_v2_semantic_review_passes(
    binding: dict[str, Any], *, repository: Path,
    axes_to_review: tuple[str, ...] = REQUIRED_AXES,
) -> dict[str, dict[str, Any]]:
    """Use existing V2 role origins, never green test tasks, as semantic authority.

    The reviewer role must have actually executed a catalog-bound, read-only
    model route on the exact revision.  Its full structured JSON analysis must
    survive unchanged inside the recorded, digest-bound role stdout. Missing,
    abbreviated, provider-failed or fabricated reviews are a hard BLOCK.
    """
    import grabowski_decision_reviews as decisions

    expected = {
        key: binding[key] for key in (
            "repo", "pr", "base_sha", "head_sha", "diff_sha256",
            "review_batch_id", "review_purpose",
        )
    }
    result = decisions.reconcile(
        repo=expected["repo"], pr=expected["pr"],
        head_sha=expected["head_sha"], base_sha=expected["base_sha"],
        diff_sha256=expected["diff_sha256"],
    )
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("attempts"), list)
        or not isinstance(result.get("errors"), list)
    ):
        raise ReviewExecutionRejected("substantive V2 reviewer execution not settled")
    # The V2 registry also contains unrelated optional decision-bound reviews.
    # Captain already distinguishes authenticated *pre-result* infrastructure
    # absence from a semantic result. Apply that SAME exact classifier, rather
    # than making five valid self-review role receipts depend on an optional
    # provider's quota. Never ignore an ambiguous result, a REJECT, a running
    # reviewer, malformed evidence, or failures of the mandatory selfrev slots.
    if result.get("status") == "settled" and result["errors"] == []:
        pass
    elif result.get("status") == "blocked" and result["errors"]:
        from grabowski_merge_guard import decision_review_blocking_errors
        optional = decision_review_blocking_errors(
            result, independent_required=False,
        )
        if optional["status"] != "optional_unavailable" or optional["errors"]:
            raise ReviewExecutionRejected("substantive V2 reviewer execution not settled")
    else:
        raise ReviewExecutionRejected("substantive V2 reviewer execution not settled")
    attempts = result["attempts"]
    if not (
        axes_to_review == REQUIRED_AXES
        or axes_to_review == (*REQUIRED_AXES, "additional_adversarial_probe")
    ):
        raise ReviewExecutionRejected("semantic method scope invalid")
    accepted: dict[str, dict[str, Any]] = {}
    used_units: set[str] = set()
    summaries: set[str] = set()
    for sequence, axis in enumerate(axes_to_review, start=1):
        slot = f"selfrev.{expected['review_batch_id'][:16]}.{axis}"
        matches = [item for item in attempts if item.get("slot") == slot]
        passes = [item for item in matches if item.get("classification") == "pass"]
        if len(passes) != 1:
            raise ReviewExecutionRejected("substantive V2 reviewer axis absent or ambiguous")
        item = passes[0]
        if any(
            prior is not item
            and (
                prior.get("classification") != "infrastructure_error"
                or prior.get("terminal") is not True
                or not decisions._attempt_started_after(item, prior)
            )
            for prior in matches
        ):
            raise ReviewExecutionRejected("substantive V2 reviewer axis absent or ambiguous")
        if (
            item.get("classification") != "pass"
            or item.get("terminal") is not True
            or item.get("terminal_status") != "succeeded"
            # Self-review authenticity is established by the independently
            # reconciled, server-bound read-only role AND verified route.
            # independence_verified is an *additional* optional external
            # reviewer-admission predicate, not a five-phase review gate.
            # Captain separately enforces an explicitly opted-in independent
            # review and retains every real material REJECT.
            or item.get("review_role_verified") is not True
            or item.get("review_route_verified") is not True
            or item.get("verdict") != "PASS_THIS_REVISION"
            or item.get("material_findings") != 0
            or any(
                not isinstance(item.get(key), str)
                or not item[key]
                for key in (
                    "origin_sha256", "result_sha256",
                    "review_role_receipt_sha256",
                    "review_route_id", "review_provider_family",
                )
            )
        ):
            raise ReviewExecutionRejected("substantive V2 reviewer result not authenticated")
        unit = item.get("unit")
        if (
            not isinstance(unit, str)
            or re.fullmatch(r"grabowski-job-[0-9a-f]{12}", unit) is None
            or unit in used_units
        ):
            raise ReviewExecutionRejected("substantive V2 reviewer task replayed")
        used_units.add(unit)
        path = decisions.JOBS_ROOT / unit / decisions.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
        try:
            receipt = decisions._read_private_json(
                path, decisions.MAX_ROLE_RECEIPT_BYTES,
                require_private_parent=True,
            )
        except (OSError, ValueError) as exc:
            raise ReviewExecutionRejected("substantive V2 role receipt unavailable") from exc
        if (
            receipt.get("receipt_sha256") != item["review_role_receipt_sha256"]
            or receipt.get("receipt_sha256") != decisions._agent_role_receipt_sha256(receipt)
            or receipt.get("verdict") != "PASS"
            or receipt.get("findings") != []
            or receipt.get("failure_classification") != "passed"
            or receipt.get("returncode") != 0
        ):
            raise ReviewExecutionRejected("substantive V2 role receipt drifted")
        stdout_tail = receipt.get("stdout_tail")
        if not isinstance(stdout_tail, str) or len(stdout_tail) > 262144:
            raise ReviewExecutionRejected("substantive V2 review content missing")
        full = stdout_tail.encode("utf-8")
        if (
            receipt.get("stdout_bytes") != len(full)
            or receipt.get("stdout_sha256") != hashlib.sha256(full).hexdigest()
        ):
            raise ReviewExecutionRejected("substantive V2 review output truncated")
        observed = _verified_provider_semantic_bytes(
            receipt, full,
            provider_family=item["review_provider_family"],
            binding=expected,
        )
        try:
            document = json.loads(
                observed.decode("utf-8"),
                object_pairs_hook=_unique_semantic_json_object,
            )
        except (ValueError, UnicodeError) as exc:
            raise ReviewExecutionRejected("substantive V2 review document invalid") from exc
        if receipt.get("review_document_object_sha256") != decisions._agent_role_command_sha256(document):
            raise ReviewExecutionRejected("substantive V2 document digest invalid")
        fields = {
            "schema_version", "kind", "repo", "pr",
            "base_sha", "head_sha", "diff_sha256",
            "review_batch_id", "review_purpose", "axis", "verdict",
            "findings", "summary", "evidence_refs", "reviewed_risks",
        }
        if expected["review_purpose"] == "post_merge_release":
            fields.add("release_binding")
        if (
            not isinstance(document, dict)
            or set(document) != fields
            or document.get("schema_version") != 1
            or document.get("kind") != "grabowski_semantic_self_review_v1"
            or document.get("verdict") != "PASS"
            or document.get("findings") != []
            or document.get("axis") != axis
            or any(document.get(key) != value for key, value in expected.items())
            or (
                expected["review_purpose"] == "post_merge_release"
                and document.get("release_binding") != binding.get("release_binding")
            )
        ):
            raise ReviewExecutionRejected("substantive V2 review binding or findings invalid")
        summary = document["summary"]
        references = document["evidence_refs"]
        risks = document["reviewed_risks"]
        if (
            not isinstance(summary, str) or len(" ".join(summary.split())) < 160
            or summary in summaries
            or not isinstance(references, list)
            or not 1 <= len(references) <= MAX_REFERENCES
            or not isinstance(risks, list)
            or not 2 <= len(risks) <= 16
        ):
            raise ReviewExecutionRejected("substantive V2 review lacks analysis")
        summaries.add(summary)
        for reference in references:
            _source_reference(
                reference, head=expected["head_sha"], base=expected["base_sha"],
                repository=repository, read_source=None,
            )
        named_risks: set[str] = set()
        for risk in risks:
            if (
                not isinstance(risk, dict)
                or set(risk) != {"risk", "assessment", "evidence_refs"}
                or not isinstance(risk["risk"], str) or len(risk["risk"].strip()) < 15
                or risk["risk"] in named_risks
                or not isinstance(risk["assessment"], str)
                or len(" ".join(risk["assessment"].split())) < 80
                or not isinstance(risk["evidence_refs"], list)
                or not 1 <= len(risk["evidence_refs"]) <= MAX_REFERENCES
            ):
                raise ReviewExecutionRejected("substantive V2 review risk analysis inadequate")
            named_risks.add(risk["risk"])
            for reference in risk["evidence_refs"]:
                _source_reference(
                    reference, head=expected["head_sha"], base=expected["base_sha"],
                    repository=repository, read_source=None,
                )
        phase = {
            "n": sequence, "axis": axis, "summary": summary,
            "evidence_refs": references, "material_findings": 0,
        }
        accepted[axis] = {
            "phase": phase,
            "provenance": {
                "slot": slot,
                "unit": unit,
                "origin_sha256": item["origin_sha256"],
                "result_sha256": item["result_sha256"],
                "review_role_receipt_sha256": item["review_role_receipt_sha256"],
                "review_route_id": item["review_route_id"],
                "review_provider_family": item["review_provider_family"],
                "semantic_document_sha256": hashlib.sha256(full).hexdigest(),
                "reviewed_risks_sha256": _digest(risks),
            },
        }
    return accepted


def verified_semantic_review_passes(
    binding: dict[str, Any], *, repository: Path,
    axes_to_review: tuple[str, ...] = REQUIRED_AXES,
) -> dict[str, dict[str, Any]]:
    """Use signed first-party model tool interactions, or genuine V2 role results."""
    try:
        return verified_first_party_semantic_review_passes(
            binding, repository=repository, axes_to_review=axes_to_review,
        )
    except FirstPartyReviewAbsent:
        return _verified_v2_semantic_review_passes(
            binding, repository=repository, axes_to_review=axes_to_review,
        )


def _task_review_repository(
    reference: Any, binding: dict[str, Any], *, receipts: Path, signers: Path,
) -> Path:
    """Recover a First-Party worktree from a signed task receipt, never the audit."""
    if (
        not isinstance(reference, dict)
        or not isinstance(reference.get("id"), str)
        or ID.fullmatch(reference["id"]) is None
    ):
        raise ReviewExecutionRejected("self-review receipt identity invalid")
    descriptor = _private_dir(receipts)
    try:
        material = _private_read(descriptor, reference["id"] + ".json", limit=MAX_RECEIPT)
        signature = _private_read(descriptor, reference["id"] + ".sig", limit=16384)
    finally:
        os.close(descriptor)
    if (
        hashlib.sha256(material).hexdigest() != reference.get("receipt_sha256")
        or hashlib.sha256(signature).hexdigest() != reference.get("signature_sha256")
    ):
        raise ReviewExecutionRejected("self-review private receipt bytes changed")
    _check_signature(material, signature, signers)
    record = _json_record(material)
    if record.get("binding") != binding:
        raise ReviewExecutionRejected("self-review signed binding mismatch")
    if record.get("semantic_first_party") is None:
        return Path.home() / "repos/grabowski"
    worktree = record.get("worktree_path")
    if (
        not isinstance(worktree, str) or not worktree.startswith("/")
        or ".." in Path(worktree).parts
    ):
        raise ReviewExecutionRejected("self-review signed worktree invalid")
    from grabowski_self_review_producer import _managed_repository_identity

    repository, _slug = _managed_repository_identity(
        Path(worktree), expected_repo=binding["repo"],
    )
    return repository


def _verify(
    audit: dict[str, Any],
    *,
    receipts: Path,
    outcomes: Path,
    signers: Path,
    repository: Path | None,
    now_unix: int,
    root_owned_signers: bool,
    read_source: Callable[[str, str], bytes] | None = None,
    capture_root: Path = CAPTURE_ROOT,
    first_party_root: Path = FIRST_PARTY_REVIEW_ROOT,
    historical_objects: bool = False,
) -> None:
    if not isinstance(audit, dict):
        raise ReviewExecutionRejected("self-review audit is absent")
    repo, pr = audit.get("repo"), audit.get("pr")
    base, head, diff = (
        audit.get("base_sha"), audit.get("head_sha"), audit.get("diff_sha256")
    )
    batch = audit.get("review_batch_id")
    if (
        not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
        or type(pr) is not int or pr <= 0
        or not isinstance(base, str) or not SHA40.fullmatch(base)
        or not isinstance(head, str) or not SHA40.fullmatch(head)
        or not isinstance(diff, str) or not SHA256.fullmatch(diff)
        or not isinstance(batch, str) or not ID.fullmatch(batch)
    ):
        raise ReviewExecutionRejected("self-review phase/revision binding invalid")
    purpose = audit.get("review_purpose", "pull_request")
    if purpose not in {"pull_request", "post_merge_release"}:
        raise ReviewExecutionRejected("self-review purpose invalid")
    release_binding = audit.get("release_binding")
    if purpose == "post_merge_release":
        if (
            not isinstance(release_binding, dict)
            or set(release_binding) != {
                "serving_release_id", "serving_tree", "target_tree",
            }
            or not isinstance(release_binding["serving_release_id"], str)
            or not release_binding["serving_release_id"]
            or any(
                not isinstance(release_binding[key], str)
                or not SHA40.fullmatch(release_binding[key])
                for key in ("serving_tree", "target_tree")
            )
        ):
            raise ReviewExecutionRejected("release source/tree binding invalid")
    elif release_binding is not None:
        raise ReviewExecutionRejected("PR self-review contains release-only binding")
    phases = audit.get("review_iterations")
    refs = audit.get("review_pass_receipts")
    if (
        not isinstance(phases, list) or not 5 <= len(phases) <= 32
        or not isinstance(refs, list) or len(refs) != len(phases)
    ):
        raise ReviewExecutionRejected("self-review receipt coverage incomplete")
    axes = [item.get("axis") if isinstance(item, dict) else None for item in phases]
    if (
        axes[:5] != list(REQUIRED_AXES)
        or any(not isinstance(axis, str) for axis in axes)
        or len(axes) != len(set(axes))
    ):
        raise ReviewExecutionRejected("self-review method axes invalid or duplicated")
    semantic_binding = {
        "repo": repo, "pr": pr, "base_sha": base, "head_sha": head,
        "diff_sha256": diff, "review_batch_id": batch,
        "review_purpose": purpose,
        **({"release_binding": release_binding} if purpose == "post_merge_release" else {}),
    }
    review_origin = audit.get("review_origin")
    if review_origin is not None and review_origin != FIRST_PARTY_AUDIT_ORIGIN:
        raise ReviewExecutionRejected("self-review origin invalid")
    if review_origin == FIRST_PARTY_AUDIT_ORIGIN:
        semantic_reviews = verified_first_party_semantic_review_passes(
            semantic_binding, repository=repository, root=first_party_root,
            signers=signers, root_owned_signers=root_owned_signers,
            now_unix=now_unix, axes_to_review=tuple(axes),
            historical_objects=historical_objects,
        )
        legacy_semantic_reviews: dict[str, dict[str, Any]] | None = None
        for phase, ref in zip(phases, refs, strict=True):
            axis = phase.get("axis") if isinstance(phase, dict) else None
            semantic = semantic_reviews.get(axis)
            if (
                not isinstance(semantic, dict)
                or semantic.get("provenance_kind")
                != "first_party_authenticated_controller"
                or phase != semantic.get("phase")
            ):
                raise ReviewExecutionRejected(
                    "direct first-party audit phase differs from signed axis output"
                )
            expected_ref = {
                "kind": FIRST_PARTY_AUDIT_ORIGIN,
                "axis": axis,
                "repo": repo,
                "base_sha": base,
                "head_sha": head,
                "diff_sha256": diff,
                "binding_sha256": _digest(semantic_binding),
                **semantic["provenance"],
            }
            if ref != expected_ref:
                # Historical signed axes had no read-ID snapshot. The old
                # sealer included signed reads after axis submission but
                # before the audit was generated. Verify that exact window,
                # never a freely supplied hash or unchecked source record.
                if (
                    not isinstance(ref, dict)
                    or {k: v for k, v in ref.items() if k != "source_reads_sha256"}
                    != {k: v for k, v in expected_ref.items() if k != "source_reads_sha256"}
                ):
                    raise ReviewExecutionRejected(
                        "direct first-party audit proof differs from signed records"
                    )
                if legacy_semantic_reviews is None:
                    stamped = audit.get("generated_at")
                    try:
                        if not isinstance(stamped, str):
                            raise ValueError("missing audit timestamp")
                        generated = datetime.fromisoformat(stamped)
                        if generated.tzinfo is None or generated.utcoffset() is None:
                            raise ValueError("naive audit timestamp")
                        seal_cutoff = int(generated.astimezone(timezone.utc).timestamp())
                        if seal_cutoff < 0 or seal_cutoff > now_unix + 300:
                            raise ValueError("audit timestamp outside observed window")
                    except (TypeError, ValueError, OverflowError, OSError) as exc:
                        raise ReviewExecutionRejected(
                            "first-party legacy audit timestamp invalid"
                        ) from exc
                    legacy_semantic_reviews = verified_first_party_semantic_review_passes(
                        semantic_binding, repository=repository, root=first_party_root,
                        signers=signers, root_owned_signers=root_owned_signers,
                        now_unix=now_unix, axes_to_review=tuple(axes),
                        legacy_seal_cutoff_unix=seal_cutoff,
                        historical_objects=historical_objects,
                    )
                legacy = legacy_semantic_reviews.get(axis)
                if not isinstance(legacy, dict) or ref != {
                    **expected_ref,
                    "source_reads_sha256": legacy["provenance"]["source_reads_sha256"],
                }:
                    raise ReviewExecutionRejected(
                        "direct first-party audit proof differs from signed records"
                    )
        return
    signer = _allowed_signers(signers, root_owned=root_owned_signers)
    if repository is None:
        repository = _task_review_repository(
            refs[0], semantic_binding, receipts=receipts, signers=signer,
        )
    _assert_no_first_party_reject_for_legacy_review(
        semantic_binding, repository=repository, root=first_party_root,
        signers=signers, root_owned_signers=root_owned_signers,
    )
    semantic_reviews = verified_semantic_review_passes(
        semantic_binding, repository=repository, axes_to_review=tuple(axes),
    )
    root_fd = _private_dir(receipts)
    seen_ids: set[str] = set()
    seen_tasks: set[str] = set()
    seen_nonces: set[str] = set()
    try:
        for index, (phase, ref) in enumerate(zip(phases, refs, strict=True), start=1):
            if not isinstance(phase, dict) or not isinstance(ref, dict) or set(ref) != {
                "id", "receipt_sha256", "signature_sha256", "output_sha256",
            }:
                raise ReviewExecutionRejected("self-review phase receipt reference malformed")
            identity = ref["id"]
            if not isinstance(identity, str) or not ID.fullmatch(identity) or identity in seen_ids:
                raise ReviewExecutionRejected("self-review receipt identity replayed")
            seen_ids.add(identity)
            for name in ("receipt_sha256", "signature_sha256", "output_sha256"):
                value = ref.get(name)
                if not isinstance(value, str) or not SHA256.fullmatch(value):
                    raise ReviewExecutionRejected("self-review receipt digest malformed")
            material = _private_read(root_fd, identity + ".json", limit=MAX_RECEIPT)
            signature = _private_read(root_fd, identity + ".sig", limit=16384)
            output = _private_read(root_fd, identity + ".out", limit=MAX_OUTPUT)
            if (
                hashlib.sha256(material).hexdigest() != ref["receipt_sha256"]
                or hashlib.sha256(signature).hexdigest() != ref["signature_sha256"]
                or hashlib.sha256(output).hexdigest() != ref["output_sha256"]
            ):
                raise ReviewExecutionRejected("self-review private receipt bytes changed")
            # A PASS must be the observed output of the allowlisted method,
            # but tampered bytes must first fail the exact private hash check.
            if re.search(rb"Ran [1-9][0-9]* tests? in ", output) is None or b"\nOK\n" not in output:
                raise ReviewExecutionRejected("self-review method execution output lacks tested PASS")
            record = _json_record(material)
            _check_signature(material, signature, signer)
            expected_binding = {
                "repo": repo, "pr": pr, "base_sha": base,
                "head_sha": head, "diff_sha256": diff, "review_batch_id": batch,
                "review_purpose": purpose,
                **(
                    {"release_binding": release_binding}
                    if purpose == "post_merge_release" else {}
                ),
            }
            if record.get("binding") != expected_binding:
                raise ReviewExecutionRejected("self-review signed binding mismatch")
            expected_semantic = semantic_reviews.get(phase.get("axis"))
            semantic_kind = (
                expected_semantic.get("provenance_kind", "v2_model_role")
                if isinstance(expected_semantic, dict) else None
            )
            if (
                semantic_kind == "first_party_authenticated_controller"
                and record.get("worktree_path") != str(repository)
            ):
                raise ReviewExecutionRejected("self-review task crossed semantic worktree")
            semantic_field = (
                "semantic_first_party"
                if semantic_kind == "first_party_authenticated_controller"
                else "semantic_v2"
            )
            if (
                not isinstance(expected_semantic, dict)
                or semantic_kind not in {
                    "v2_model_role", "first_party_authenticated_controller",
                }
                or phase != expected_semantic.get("phase")
                or record.get(semantic_field) != expected_semantic.get("provenance")
                or (
                    semantic_field == "semantic_first_party"
                    and record.get("semantic_v2") is not None
                )
                or (
                    semantic_field == "semantic_v2"
                    and record.get("semantic_first_party") is not None
                )
            ):
                raise ReviewExecutionRejected(
                    "signed self-review not based on authentic semantic review"
                )
            if (
                record.get("schema_version") != 1
                or record.get("kind") != KIND
                or record.get("producer") != PRODUCER
                or record.get("n") != index
                or record.get("axis") != phase.get("axis")
                or record.get("review_pass_sha256") != _digest(phase)
                or record.get("stdout_sha256") != ref["output_sha256"]
                or record.get("sandbox") != "isolated-read-only"
                or record.get("exit_code") != 0
            ):
                raise ReviewExecutionRejected("self-review signed phase origin mismatch")
            nonce = record.get("execution_nonce")
            task = record.get("task")
            if (
                not isinstance(nonce, str) or not ID.fullmatch(nonce)
                or nonce in seen_nonces or not isinstance(task, dict)
                or task.get("id") in seen_tasks
            ):
                raise ReviewExecutionRejected("self-review task or nonce replayed")
            seen_nonces.add(nonce)
            seen_tasks.add(task["id"])
            created = record.get("observed_at_unix")
            if (
                type(created) is not int or created > now_unix + 60
                or created < now_unix - 86400
            ):
                raise ReviewExecutionRejected("self-review execution observation stale")
            references = phase.get("evidence_refs")
            if not isinstance(references, list) or not 1 <= len(references) <= MAX_REFERENCES:
                raise ReviewExecutionRejected("self-review phase evidence references missing")
            if record.get("evidence_refs_sha256") != _digest(references):
                raise ReviewExecutionRejected("self-review evidence list was not observed by issuer")
            _task_outcome(record, outcomes, output, capture_root=capture_root)
            attested_report = observed_phase_report(
                output, binding=expected_binding, axis=phase["axis"],
            )
            if record.get("source_inspection_report_sha256") != _digest(attested_report):
                raise ReviewExecutionRejected(
                    "signed source inspection differs from recorded technical task"
                )
            for item in references:
                _source_reference(
                    item, head=head, repository=repository,
                    read_source=read_source, base=base,
                )
    finally:
        os.close(root_fd)


@_scoped_signature_verification
def review_receipt_errors(
    audit: Any, *,
    _receipts: Path = RECEIPT_ROOT,
    _signers: Path = TRUSTED_SIGNERS,
    _first_party_root: Path = FIRST_PARTY_REVIEW_ROOT,
    _repository: Path | None = None,
    _root_owned_signers: bool = True,
    _now_unix: int | None = None,
) -> list[str]:
    """Verify Captain/Gate evidence; production callers use pinned defaults.

    Underscored overrides exist only for real offline cryptographic fixtures;
    no serialized audit field can select a signer, state root, or checkout.
    """
    try:
        _verify(
            audit, receipts=_receipts, outcomes=OUTCOME_ROOT,
            signers=_signers, repository=_repository,
            now_unix=int(time.time()) if _now_unix is None else _now_unix,
            root_owned_signers=_root_owned_signers,
            first_party_root=_first_party_root,
            # Issuance/sealing require an admitted live review source. Once
            # signed, a committed PR's exact object evidence is independent
            # of the lifetime of that writer/checkout. The existing canonical
            # verifier checks origin, raw diff, paths, signed diff and blobs;
            # live PR/head/base and mutation authority remain Captain gates.
            historical_objects=(
                isinstance(audit, dict)
                and audit.get("review_origin") == FIRST_PARTY_AUDIT_ORIGIN
                and audit.get("review_purpose", "pull_request") == "pull_request"
            ),
        )
    except (
        ReviewExecutionRejected, FileNotFoundError, PermissionError, OSError,
        TypeError, ValueError,
    ) as exc:
        return ["high_critical_server_review_provenance_invalid:" + type(exc).__name__]
    return []
