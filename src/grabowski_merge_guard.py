from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Protocol
from urllib.parse import quote, urlsplit
import weakref

import grabowski_decision_reviews as decision_reviews
import grabowski_git_ssh
from grabowski_pr_diff import (
    GITHUB_PR_DIFF_IDENTITY_CANONICALIZATION,
    GITHUB_PR_FILES_API_LIMIT,
    LOCAL_PR_DIFF_MAX_BYTES, LOCAL_PR_MAX_CHANGED_PATHS,
    LOCAL_PR_MAX_CHANGED_PATH_BYTES, LOCAL_PR_MAX_SINGLE_PATH_BYTES,
    bound_local_pr_file_records, large_pr_file_sample_errors,
    canonicalize_github_pr_diff_identity,
    github_pr_diff_identity_sha256,
    github_pr_diff_identity_sha256_v1,
    bound_local_pr_git_diff,
    BoundLocalDiffError,
)


@contextmanager
def _first_party_merge_signer_snapshot_guard(review_evidence: Any):
    """Hold historical signed REJECTs fixed through Captain merge dispatch.

    Both direct first-party and legacy high-critical audits validate signed
    first-party REJECT history. The established receipt lock is shared during
    final revalidation and the actual merge effect. An authenticated REJECT
    submission requires the same lock exclusively and must wait.
    """
    if (
        not isinstance(review_evidence, dict)
        or (
            review_evidence.get("review_tier") not in {
                "very_small", "documentation", "standard", "important_repo",
                "high_critical",
            }
            and review_evidence.get("review_origin")
            != "first_party_authenticated_controller_v1"
        )
    ):
        yield
        return
    import grabowski_self_review_execution as source
    root = source.FIRST_PARTY_REVIEW_ROOT
    if (root / ".lock").exists():
        descriptor = source._first_party_lock(root, read_only=True)
    else:
        # Pin the lock before a concurrent first-ever session can create it.
        # Downgrade EX -> SH atomically so nested signed-history readers
        # may take their ordinary shared lock without a self-deadlock.
        descriptor = source._first_party_lock(root)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH)
        except BaseException:
            source._release_first_party_lock(descriptor)
            raise
    try:
        yield
    finally:
        source._release_first_party_lock(descriptor)


def _signed_first_party_material_history_errors(bindings: dict[str, Any]) -> list[str]:
    """Recheck immutable signed material debt for ordinary self-review tiers.

    Only signed records of this exact repo/PR/base/head/diff can match.
    An empty registry is legitimate; an untrustworthy present registry is not.
    The caller holds the same signer lock until the GitHub merge effect.
    """
    import grabowski_self_review_execution as provenance

    root = provenance.FIRST_PARTY_REVIEW_ROOT
    registry = root / "sessions"
    if registry.is_symlink():
        return ["merge_guard_signed_first_party_history_invalid"]
    if not registry.exists():
        return []
    repo = bindings.get("repository")
    if not isinstance(repo, str) or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) is None:
        return ["merge_guard_signed_first_party_history_binding_invalid"]
    # Only GitHub origins supported by the signed FirstParty producer may
    # carry authenticated REJECT history. Never bypass this check for an
    # explicitly admitted product or research repo. Canonicalize ASCII
    # GitHub case aliases before the historical signed-record comparison.
    owner, _, name = repo.partition("/")
    normalized = ("heimgewebe/" + name) if owner.lower() == "heimgewebe" else repo.lower()
    if provenance.FIRST_PARTY_ALLOWED_REPO.fullmatch(normalized) is None:
        return []
    repo = normalized
    binding = {
        "repo": repo,
        "pr": bindings.get("pull_request"),
        "base_sha": bindings.get("base_sha"),
        "head_sha": bindings.get("head_sha"),
        "diff_sha256": bindings.get("diff_sha256"),
        "review_batch_id": "0" * 32,
        "review_purpose": "pull_request",
    }
    try:
        provenance._assert_no_first_party_reject_for_legacy_review(
            binding,
            repository=Path.home() / "repos" / repo.split("/")[-1],
            root=root, signers=provenance.TRUSTED_SIGNERS,
            root_owned_signers=True,
        )
    except (provenance.ReviewExecutionRejected, OSError, ValueError, KeyError, TypeError):
        return ["merge_guard_signed_first_party_material_reject_or_invalid_history"]
    return []


class MergeGuardResourceAuthority(Protocol):
    """Exact resource operations required by the Captain merge guard.

    The resource store remains the authority; the merge guard receives that
    authority from the composition root instead of importing it itself.
    """

    def acquire_merge_guard_resources(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def reconcile_delegated_operator_leases(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def release_resources(self, *args: Any, **kwargs: Any) -> Any: ...

    def release_task_authority_adoption(self, *args: Any, **kwargs: Any) -> Any: ...


_REQUIRED_RESOURCE_AUTHORITY_METHODS = (
    "acquire_merge_guard_resources",
    "reconcile_delegated_operator_leases",
    "release_resources",
    "release_task_authority_adoption",
)


def _require_merge_guard_resource_authority(
    authority: MergeGuardResourceAuthority,
) -> MergeGuardResourceAuthority:
    missing = [
        name
        for name in _REQUIRED_RESOURCE_AUTHORITY_METHODS
        if not callable(getattr(authority, name, None))
    ]
    if missing:
        raise ValueError(
            "merge guard resource authority is missing required operations: "
            + ", ".join(missing)
        )
    return authority


_SHA40_RE = re.compile(r"[0-9a-f]{40}\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_OWNER_RE = re.compile(r"[A-Za-z0-9._:@-]{1,128}\Z")
_GITHUB_REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_GITHUB_LOGIN_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z")
_GITHUB_ID_NOREPLY_CUTOFF = datetime(2017, 7, 19, tzinfo=timezone.utc)
_GITHUB_SCP_REMOTE_RE = re.compile(r"(?:[^@\s]+@)?github\.com:(?P<path>[^?#\s]+)\Z", re.IGNORECASE)
_MERGE_GUARD_TTL_SECONDS = 300
_MERGE_GUARD_MAX_CHANGED_PATHS = LOCAL_PR_MAX_CHANGED_PATHS
# GitHub returns at most 3,000 PR file records, even with pagination.
_MERGE_GUARD_GITHUB_PR_FILES_API_LIMIT = GITHUB_PR_FILES_API_LIMIT
_MERGE_GUARD_MAX_CHANGED_PATH_BYTES = LOCAL_PR_MAX_CHANGED_PATH_BYTES
_MERGE_GUARD_MAX_SINGLE_CHANGED_PATH_BYTES = LOCAL_PR_MAX_SINGLE_PATH_BYTES
_MERGE_GUARD_GITHUB_DIFF_MAX_FILES = 300
_MERGE_GUARD_MAX_DIFF_BYTES = LOCAL_PR_DIFF_MAX_BYTES
_MERGE_GUARD_BINARY_DIFF_RE = re.compile(
    rb"(?m)^(?:GIT binary patch|Binary files [^\r\n]+ and [^\r\n]+ differ)\r?$"
)

def _merge_guard_mbox_patch_matches_diff(
    patch_bytes: bytes, diff_bytes: bytes, expected_head: str
) -> bool:
    """Require mail-wrapped per-commit diffs to equal the live cumulative diff.

    Mail headers and exact terminal format-patch footers may be removed;
    file hunks, blob identities, and binary payload bytes remain significant.
    """
    if (
        not patch_bytes
        or not diff_bytes
        or len(patch_bytes) > _MERGE_GUARD_MAX_DIFF_BYTES
        or len(diff_bytes) > _MERGE_GUARD_MAX_DIFF_BYTES
        or _SHA40_RE.fullmatch(expected_head) is None
    ):
        return False
    boundaries = list(re.finditer(
        rb"(?m)^From (?P<sha>[0-9a-f]{40}) Mon Sep 17 00:00:00 2001\r?$",
        patch_bytes,
    ))
    if (
        not boundaries
        or boundaries[0].start() != 0
        or len(boundaries) > 250
        or boundaries[-1].group("sha") != expected_head.encode("ascii")
    ):
        return False
    sections: list[bytes] = []
    for index, boundary in enumerate(boundaries):
        end = boundaries[index + 1].start() if index + 1 < len(boundaries) else len(patch_bytes)
        block = patch_bytes[boundary.end() + 1:end]
        # Parse the mail header up to its first blank line. A standalone
        # "---" or "diff --git" in the commit message is not a trusted
        # format-patch delimiter; it must not hide a forged diff.
        header_end = re.search(rb"\r?\n\r?\n", block)
        if header_end is None or header_end.start() > 64 * 1024:
            return False
        headers = block[:header_end.start()].splitlines()
        if (
            not headers
            or not headers[0].startswith(b"From: ")
            or not any(line.startswith(b"Subject: ") for line in headers)
            or any(
                re.fullmatch(
                    rb"(?:[A-Za-z0-9-]{1,64}:[^\r\n]*|[ \t][^\r\n]*)",
                    line,
                ) is None
                for line in headers
            )
        ):
            return False
        body = block[header_end.end():]
        diff_start = re.search(rb"(?m)^diff --git ", body)
        if diff_start is None:
            return False
        section = body[diff_start.start():]
        # Git format-patch may append a version trailer after the final hunk.
        # Only the exact terminal signature is ignored; all patch bytes
        # otherwise remain significant in the cumulative diff comparison.
        footer = re.search(
            rb"(?m)^-- \r?\n[0-9][A-Za-z0-9.+-]{0,127}\r?\n(?:\r?\n)*\Z",
            section,
        )
        if footer is not None:
            section = section[:footer.start()]
        sections.append(section.rstrip(b"\n") + b"\n")
    return b"".join(sections) == diff_bytes.rstrip(b"\n") + b"\n"


_MERGE_GUARD_REPLAY_PARAMETERS = frozenset({"merge_lease_snapshot", "merge_guard_receipt"})
_CODEX_REVIEW_ACTORS = frozenset({
    "chatgpt-codex-connector",
    "chatgpt-codex-connector[bot]",
})
_CLAUDE_REVIEW_ACTORS = frozenset({
    "claude",
    "claude[bot]",
    "claude-code",
    "claude-code[bot]",
    "anthropic",
    "anthropic[bot]",
})
_TRUSTED_REVIEW_FINDING_ACTORS = _CODEX_REVIEW_ACTORS | _CLAUDE_REVIEW_ACTORS
_CODEX_REQUEST_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
_CODEX_REVIEW_MAX_PAGES = 10
_CODEX_REVIEW_MAX_ITEMS = 1000
_CODEX_THREAD_MAX_PAGES = 10
_CODEX_THREAD_MAX_ITEMS = 1000
_CODEX_REQUEST_RE = re.compile(
    r"<!--\s*grabowski-codex-review-request:v1\s*(\{.*?\})\s*-->",
    re.DOTALL,
)
_CODEX_CLEAN_FOOTER_PATTERN = (
    r"<details> <summary>ℹ️ About Codex in GitHub</summary>\n"
    r"<br/>\n\n"
    r"\[Your team has set up Codex to review pull requests in this repo\]"
    r"\(https://chatgpt\.com/codex/cloud/settings/general\)\. "
    r"Reviews are triggered when you\n"
    r"- Open a pull request for review\n"
    r"- Mark a draft as ready\n"
    r'- Comment "@codex review"\.\n\n'
    r"If Codex has suggestions, it will comment; otherwise it will react with 👍\."
    r"\n{2,6}"
    r"Codex can also answer questions or update the PR\. Try commenting "
    r'"@codex address that feedback"\.\n\n'
    r"</details>"
)
_CODEX_CLEAN_RECEIPT_MARKER = "<!-- codex-review-receipt:v1 -->\n\n"
_CODEX_CLEAN_RESULT_RE = re.compile(
    r"\ACodex Review: Didn't find any major issues\. "
    r"(?:[^\n]{0,79}[.!?]|[^\n]{0,62}:[a-z0-9_+-]{1,16}:)\n\n"
    r"\*\*Reviewed commit:\*\* `([0-9a-f]{10,40})`\n\n"
    + _CODEX_CLEAN_FOOTER_PATTERN
    + r"\Z"
)
_CODEX_THREADS_QUERY = """
query($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviews(last: 100) {
        nodes {
          databaseId
          state
          submittedAt
          author { login }
          commit { oid }
        }
        pageInfo { hasPreviousPage }
      }
      reviewThreads(first: 100, after: $after) {
        nodes {
          id
          isResolved
          comments(first: 100) {
            nodes {
              databaseId
              createdAt
              author { login }
              commit { oid }
              pullRequestReview { databaseId }
            }
            pageInfo { hasNextPage }
          }
        }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
""".strip()
_SERVER_ACTOR_SCHEMA_VERSION = 1
_SERVER_ACTOR_KIND = "grabowski_server_runtime_actor_identity"
_SERVER_ACTOR_TTL_SECONDS = 300
_SERVER_ACTOR_SECRET = secrets.token_bytes(32)
_SERVER_ACTOR_LOCK = threading.Lock()
_SERVER_ACTOR_SESSIONS: weakref.WeakKeyDictionary[
    Any, tuple[weakref.ReferenceType[Any], str]
] = weakref.WeakKeyDictionary()
_SERVER_ACTOR_FALLBACK_TTL_SECONDS = 300
_SERVER_ACTOR_FALLBACK_MAX_SESSIONS = 1024


class _ServerActorFallbackSession:
    __slots__ = ("session", "session_nonce", "expires_at_monotonic")

    def __init__(
        self,
        session: Any,
        session_nonce: str,
        expires_at_monotonic: float,
    ) -> None:
        self.session = session
        self.session_nonce = session_nonce
        self.expires_at_monotonic = expires_at_monotonic


_SERVER_ACTOR_FALLBACK_SESSIONS: dict[int, _ServerActorFallbackSession] = {}
_SERVER_ACTOR_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "owner_id",
        "profile",
        "issued_at_unix",
        "expires_at_unix",
        "proof_sha256",
    }
)
_SERVER_TASK_DELEGATION_SCHEMA_VERSION = 1
_SERVER_TASK_DELEGATION_KIND = "grabowski_server_task_lease_delegation"
_SERVER_TASK_DELEGATION_TTL_SECONDS = 300
_SERVER_TASK_DELEGATION_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "actor_owner_id",
        "actor_identity_sha256",
        "task_id",
        "lease_owner_id",
        "task_record_sha256",
        "resource_keys",
        "resource_keys_sha256",
        "lease_bindings_sha256",
        "captain_request_sha256",
        "issued_at_unix",
        "expires_at_unix",
        "proof_sha256",
    }
)
_SERVER_OPERATOR_DELEGATION_SCHEMA_VERSION = 1
_SERVER_OPERATOR_DELEGATION_KIND = "grabowski_server_operator_lease_delegation"
_SERVER_OPERATOR_DELEGATION_TTL_SECONDS = 300
_SERVER_BUREAU_DELEGATION_SCHEMA_VERSION = 1
_SERVER_BUREAU_DELEGATION_KIND = "grabowski_server_bureau_run_lease_delegation"
_SERVER_BUREAU_DELEGATION_TTL_SECONDS = 300
_LEASE_SNAPSHOT_KEYS = frozenset(
    {
        "resource_key",
        "owner_id",
        "acquired_at_unix",
        "updated_at_unix",
        "expires_at_unix",
        "metadata_sha256",
    }
)
_SERVER_OPERATOR_DELEGATION_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "actor_owner_id",
        "actor_identity_sha256",
        "lease_owner_id",
        "resource_keys",
        "resource_keys_sha256",
        "lease_snapshots",
        "lease_bindings_sha256",
        "captain_request_sha256",
        "issued_at_unix",
        "expires_at_unix",
        "proof_sha256",
    }
)
_SERVER_BUREAU_DELEGATION_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "actor_owner_id",
        "actor_identity_sha256",
        "run_id",
        "task_id",
        "worker_id",
        "lease_owner_id",
        "resource_keys",
        "resource_keys_sha256",
        "lease_snapshots",
        "lease_bindings_sha256",
        "coordination_sha256",
        "captain_request_sha256",
        "issued_at_unix",
        "expires_at_unix",
        "proof_sha256",
    }
)
_SERVER_RESERVED_PARAMETER_KEYS = frozenset(
    {
        "_server_runtime_actor_identity",
        "_server_task_lease_delegation",
        "_server_operator_lease_delegation",
        "_server_bureau_run_lease_delegation",
    }
)
_TASK_OWNER_RE = re.compile(r"task:([0-9a-f]{24})\Z")
_DIRECT_OPERATOR_OWNER_RE = re.compile(r"operator:[A-Za-z0-9._:@-]{1,119}\Z")
_BUREAU_RUN_RE = re.compile(r"BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\Z")
_BUREAU_RUN_OWNER_RE = re.compile(r"bureau-run:(BUR-RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10})\Z")


def _normalize_codex_comment_body(value: str) -> str:
    normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip() for line in normalized.split("\n")).rstrip("\n")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _server_actor_weak_session_nonce(session: Any) -> str | None:
    """Return a nonce only when WeakKeyDictionary has object-identity semantics."""
    session_type = type(session)
    if (
        session_type.__eq__ is not object.__eq__
        or session_type.__hash__ is not object.__hash__
    ):
        return None
    try:
        entry = _SERVER_ACTOR_SESSIONS.get(session)
    except TypeError:
        return None
    if entry is not None:
        session_ref, session_nonce = entry
        return session_nonce if session_ref() is session else None
    session_nonce = secrets.token_hex(32)
    try:
        session_ref = weakref.ref(session)
        _SERVER_ACTOR_SESSIONS[session] = (session_ref, session_nonce)
    except TypeError:
        return None
    return session_nonce


def _prune_server_actor_fallback_sessions(*, now_monotonic: float) -> None:
    expired_session_ids = [
        session_id
        for session_id, entry in _SERVER_ACTOR_FALLBACK_SESSIONS.items()
        if entry.expires_at_monotonic <= now_monotonic
    ]
    for session_id in expired_session_ids:
        _SERVER_ACTOR_FALLBACK_SESSIONS.pop(session_id, None)


def _server_actor_fallback_session_nonce(
    session: Any,
    *,
    now_monotonic: float,
) -> str:
    """Return a bounded strong-reference nonce without consulting object equality."""
    session_id = id(session)
    entry = _SERVER_ACTOR_FALLBACK_SESSIONS.get(session_id)
    if entry is not None:
        if entry.session is session:
            entry.expires_at_monotonic = (
                now_monotonic + _SERVER_ACTOR_FALLBACK_TTL_SECONDS
            )
            _SERVER_ACTOR_FALLBACK_SESSIONS.pop(session_id)
            _SERVER_ACTOR_FALLBACK_SESSIONS[session_id] = entry
            return entry.session_nonce
        # The strong reference makes this unreachable under normal Python id rules.
        # If those assumptions ever change, rotate instead of aliasing the objects.
        _SERVER_ACTOR_FALLBACK_SESSIONS.pop(session_id)

    while len(_SERVER_ACTOR_FALLBACK_SESSIONS) >= _SERVER_ACTOR_FALLBACK_MAX_SESSIONS:
        oldest_session_id = next(iter(_SERVER_ACTOR_FALLBACK_SESSIONS))
        _SERVER_ACTOR_FALLBACK_SESSIONS.pop(oldest_session_id)

    session_nonce = secrets.token_hex(32)
    _SERVER_ACTOR_FALLBACK_SESSIONS[session_id] = _ServerActorFallbackSession(
        session,
        session_nonce,
        now_monotonic + _SERVER_ACTOR_FALLBACK_TTL_SECONDS,
    )
    return session_nonce


def issue_server_runtime_actor_identity(
    session: Any,
    *,
    profile: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Issue one short-lived, server-authenticated owner identity for an MCP session."""
    if session is None:
        raise ValueError("server runtime actor session is required")
    if _OWNER_RE.fullmatch(profile) is None:
        raise ValueError("server runtime actor profile is invalid")
    with _SERVER_ACTOR_LOCK:
        now_monotonic = time.monotonic()
        _prune_server_actor_fallback_sessions(now_monotonic=now_monotonic)
        session_nonce = _server_actor_weak_session_nonce(session)
        if session_nonce is None:
            session_nonce = _server_actor_fallback_session_nonce(
                session,
                now_monotonic=now_monotonic,
            )
    owner_digest = hmac.new(
        _SERVER_ACTOR_SECRET,
        b"owner\x00" + session_nonce.encode("ascii") + b"\x00" + profile.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    issued_at = int(time.time()) if now_unix is None else int(now_unix)
    payload: dict[str, Any] = {
        "schema_version": _SERVER_ACTOR_SCHEMA_VERSION,
        "kind": _SERVER_ACTOR_KIND,
        "owner_id": f"runtime-actor:{owner_digest}",
        "profile": profile,
        "issued_at_unix": issued_at,
        "expires_at_unix": issued_at + _SERVER_ACTOR_TTL_SECONDS,
    }
    payload["proof_sha256"] = hmac.new(
        _SERVER_ACTOR_SECRET,
        _canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return payload


def verify_server_runtime_actor_identity(
    value: Any,
    *,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Verify a server-issued runtime actor proof and return bounded receipt evidence."""
    if not isinstance(value, dict) or set(value) != _SERVER_ACTOR_KEYS:
        raise ValueError("server runtime actor identity shape is invalid")
    if value.get("schema_version") != _SERVER_ACTOR_SCHEMA_VERSION:
        raise ValueError("server runtime actor identity schema is invalid")
    if value.get("kind") != _SERVER_ACTOR_KIND:
        raise ValueError("server runtime actor identity kind is invalid")
    owner_id = value.get("owner_id")
    profile = value.get("profile")
    if not isinstance(owner_id, str) or _OWNER_RE.fullmatch(owner_id) is None:
        raise ValueError("server runtime actor owner is invalid")
    if not isinstance(profile, str) or _OWNER_RE.fullmatch(profile) is None:
        raise ValueError("server runtime actor profile is invalid")
    issued_at = value.get("issued_at_unix")
    expires_at = value.get("expires_at_unix")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ValueError("server runtime actor issue time is invalid")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ValueError("server runtime actor expiry is invalid")
    if expires_at - issued_at != _SERVER_ACTOR_TTL_SECONDS:
        raise ValueError("server runtime actor lifetime is invalid")
    current = int(time.time()) if now_unix is None else int(now_unix)
    if issued_at > current + 5 or expires_at < current:
        raise ValueError("server runtime actor identity is not current")
    unsigned = {key: value[key] for key in value if key != "proof_sha256"}
    expected_proof = hmac.new(
        _SERVER_ACTOR_SECRET,
        _canonical_json(unsigned).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    proof = value.get("proof_sha256")
    if not isinstance(proof, str) or not hmac.compare_digest(proof, expected_proof):
        raise ValueError("server runtime actor proof is invalid")
    return {
        "owner_id": owner_id,
        "profile": profile,
        "identity_sha256": _sha256_json(value),
        "issued_at_unix": issued_at,
        "expires_at_unix": expires_at,
    }


def captain_request_sha256(parameters: dict[str, Any]) -> str:
    if not isinstance(parameters, dict):
        raise ValueError("captain request parameters must be an object")
    visible = {
        key: value
        for key, value in parameters.items()
        if key not in _SERVER_RESERVED_PARAMETER_KEYS and key != "session_escalation"
    }
    return _sha256_json(visible)


REVIEW_POLICY_VERSION = 5  # Server-attested phases; bound to review_evidence_schemas.py.
HIGH_CRITICAL_REVIEW_AXES = (
    "contracts_correctness",
    "regression_compatibility",
    "tests_negative_cases",
    "security_authority_concurrency",
    "adversarial_countercheck",
)


def high_critical_review_pass_evidence_errors(evidence: Any) -> list[str]:
    """Validate the full five-pass audit records, not a caller-supplied hex digest.

    Structural integrity does not independently authenticate who performed a
    review. The trusted review producer and existing PR/CI origin gates remain
    mandatory and cannot be inferred from this function.
    """
    if not isinstance(evidence, dict):
        return ["high_critical_review_pass_records_missing_or_invalid"]
    passes = evidence.get("review_iterations")
    if not isinstance(passes, list) or not 5 <= len(passes) <= 32:
        return ["high_critical_review_pass_records_missing_or_invalid"]
    errors: list[str] = []
    if type(evidence.get("actual_review_iterations")) is not int or (
        evidence["actual_review_iterations"] != len(passes)
    ):
        errors.append("high_critical_review_pass_count_mismatch")
    axes = [
        item.get("axis") if isinstance(item, dict) else None
        for item in passes
    ]
    if (
        axes[:5] != list(HIGH_CRITICAL_REVIEW_AXES)
        or evidence.get("review_pass_axes") != axes
    ):
        errors.append("high_critical_review_axes_invalid")
    summaries: list[str] = []
    for index, item in enumerate(passes, start=1):
        if not isinstance(item, dict):
            errors.append("high_critical_review_pass_record_invalid")
            continue
        if type(item.get("n")) is not int or item["n"] != index:
            errors.append("high_critical_review_pass_number_invalid")
        summary = item.get("summary")
        if not isinstance(summary, str) or len(" ".join(summary.split())) < 36:
            errors.append("high_critical_review_pass_summary_invalid")
        else:
            summaries.append(" ".join(summary.split()).casefold())
        refs = item.get("evidence_refs")
        if (
            not isinstance(refs, list) or not refs
            or len(refs) > 64
            or any(
                not isinstance(ref, str) or not 8 <= len(ref) <= 1024
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in ref)
                for ref in refs
            )
        ):
            errors.append("high_critical_review_pass_refs_invalid")
        count = item.get("material_findings")
        if type(count) is not int or count < 0:
            errors.append("high_critical_review_pass_findings_invalid")
    if len(summaries) != len(set(summaries)):
        errors.append("high_critical_review_pass_summaries_duplicated")
    try:
        encoded = json.dumps(
            passes, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        return [*errors, "high_critical_review_pass_serialization_invalid"]
    if len(encoded) > 64 * 1024:
        errors.append("high_critical_review_pass_records_oversized")
    digest = evidence.get("review_pass_evidence_sha256")
    if (
        not isinstance(digest, str)
        or _SHA256_RE.fullmatch(digest) is None
        or digest != hashlib.sha256(encoded).hexdigest()
    ):
        errors.append("high_critical_review_pass_evidence_digest_invalid")
    # Hashes alone prove bytes, not that reviews actually ran. Do not accept
    # a client-authored five-pass packet without server-signed, task-bound
    # private execution receipts. Malformed records fail before private reads.
    if not errors:
        from grabowski_self_review_execution import review_receipt_errors
        errors.extend(review_receipt_errors(evidence))
    return errors


def independent_review_requirement(parameters: dict[str, Any]) -> dict[str, Any]:
    """Separate risk-scaled self-review quality from explicit reviewer opt-in.

    Missing, malformed or obsolete audit policy evidence blocks every merge.
    A historical high-critical requirement is not silently waived: it must be
    replaced by a fresh current-policy audit bound to this exact PR revision.
    """
    review_evidence = parameters.get("review_evidence")
    review_tier = (
        review_evidence.get("review_tier")
        if isinstance(review_evidence, dict)
        else None
    )
    policy_value = (
        review_evidence.get("independent_review_required")
        if isinstance(review_evidence, dict)
        else None
    )
    explicit_value = parameters.get("independent_review_required")
    errors: list[str] = []
    if not isinstance(review_evidence, dict):
        errors.append("review_evidence_missing")
    else:
        version = review_evidence.get("review_policy_version")
        if type(version) is not int or version != REVIEW_POLICY_VERSION:
            errors.append("review_policy_version_stale_or_invalid")
        if type(policy_value) is not bool:
            errors.append("independent_review_policy_invalid")
    if explicit_value is not None and type(explicit_value) is not bool:
        errors.append("independent_review_required_invalid")
    high_critical_risk = review_tier == "high_critical"
    if high_critical_risk:
        minimum = (
            review_evidence.get("minimum_review_iterations")
            if isinstance(review_evidence, dict) else None
        )
        actual = (
            review_evidence.get("actual_review_iterations")
            if isinstance(review_evidence, dict) else None
        )
        if (
            type(minimum) is not int or minimum != 5
            or type(actual) is not int or actual < 5
        ):
            errors.append("high_critical_self_review_depth_invalid")
        errors.extend(high_critical_review_pass_evidence_errors(review_evidence))
    policy_required = policy_value is True
    explicitly_required = explicit_value is True
    return {
        "review_tier": review_tier,
        "high_critical_risk": high_critical_risk,
        "high_critical_floor": False,
        "review_policy_version": REVIEW_POLICY_VERSION,
        "policy_required": policy_required,
        "explicitly_required": explicitly_required,
        "required": policy_required or explicitly_required,
        "errors": errors,
    }


def decision_review_blocking_errors(
    reconciliation: Any, *, independent_required: bool,
) -> dict[str, Any]:
    """Preserve all review debt; distinguish *proven* pre-result outages.

    Optional reviewer unavailability is not a semantic review verdict. Ignore
    only three precisely classified infrastructure-only error families when
    every same-slot attempt is a terminal, authentic, result-free infrastructure
    attempt or a failed job with only its validated native finalization published.
    A material REJECT, unresolved job, malformed origin, stale diff, or any other
    error always survives. Do not synthesize a PASS or 'settled'.
    """
    if not isinstance(reconciliation, dict):
        return {
            "errors": ["decision_review_reconciliation_invalid"],
            "ignored_unavailable": [], "status": "blocked",
        }
    raw_errors = reconciliation.get("errors")
    if not isinstance(raw_errors, list) or any(
        not isinstance(item, str) or not item for item in raw_errors
    ):
        return {
            "errors": ["decision_review_reconciliation_errors_invalid"],
            "ignored_unavailable": [], "status": "blocked",
        }
    if independent_required or not raw_errors:
        return {
            "errors": list(raw_errors),
            "ignored_unavailable": [],
            "status": reconciliation.get("status"),
        }

    attempts = reconciliation.get("attempts")
    slots = reconciliation.get("slots")
    total = reconciliation.get("attempt_count")
    if (
        not isinstance(attempts, list) or not isinstance(slots, list)
        or type(total) is not int or total != len(attempts)
        or type(reconciliation.get("slot_count")) is not int
        or reconciliation["slot_count"] != len(slots)
        or not attempts or not slots
    ):
        return {
            "errors": list(raw_errors),
            "ignored_unavailable": [], "status": "blocked",
        }
    by_slot: dict[str, list[dict[str, Any]]] = {}
    for item in attempts:
        if not isinstance(item, dict) or not isinstance(item.get("slot"), str):
            return {
                "errors": list(raw_errors), "ignored_unavailable": [], "status": "blocked",
            }
        by_slot.setdefault(item["slot"], []).append(item)
    eligible: dict[str, set[str]] = {}
    for slot in slots:
        if not isinstance(slot, dict) or not isinstance(slot.get("slot"), str):
            continue
        name = slot["slot"]
        rows = by_slot.get(name, [])
        if any(
            not isinstance(row, dict) or not isinstance(row.get("unit"), str)
            for row in rows
        ):
            continue
        if (
            not rows or type(slot.get("attempt_count")) is not int
            or slot["attempt_count"] != len(rows)
            or any(
                type(slot.get(field)) is not int or slot[field] != expected
                for field, expected in (
                    ("pass_count", 0),
                    ("independent_pass_count", 0),
                    ("material_reject_count", 0),
                    ("unresolved_count", 0),
                    ("infrastructure_error_count", len(rows)),
                )
            )
            or slot.get("units_sha256")
            != _sha256_json(sorted(row.get("unit") for row in rows))
            or any(
                not isinstance(row.get("unit"), str)
                or re.fullmatch(r"grabowski-job-[0-9a-f]{12}", row["unit"]) is None
                or re.fullmatch(r"[0-9a-f]{64}", str(row.get("origin_sha256"))) is None
                or row.get("terminal") is not True
                or row.get("classification") not in {"infrastructure_error", "finalized_without_published_review"}
                or row.get("verdict") is not None
                or row.get("material_findings") is not None
                or row.get("result_sha256") is not None
                or row.get("diff_identity_deferred") is not False
                # Legacy "infrastructure_error" can mean an unstructured
                # semantic REJECT. Optional absence is advisory only for
                # a server-proven never-started job or a fully verified V2
                # role receipt proving auth refusal, quota exhaustion, or
                # an exact result-free 401 without asserting HTTP origin.
                or not (
                    (
                        row.get("classification") == "infrastructure_error"
                        and row.get("terminal_status") == "launch_failed"
                        and row.get("stdout_tail_sha256") is None
                        and row.get("review_role_receipt_sha256") is None
                        and row.get("pre_result_quota_failure_verified") is False
                        and row.get("pre_result_auth_failure_verified") is not True
                        and row.get("pre_result_unattributed_failure_verified") is not True
                    )
                    or (
                        row.get("classification") == "finalized_without_published_review"
                        and row.get("terminal_status") == "failed"
                        and isinstance(row.get("stdout_tail_sha256"), str)
                        and _SHA256_RE.fullmatch(row["stdout_tail_sha256"]) is not None
                        and row.get("review_role_receipt_sha256") is None
                        and row.get("review_role_verified") is False
                        and row.get("review_route_verified") is False
                        and row.get("independence_verified") is False
                    )
                    or (
                        row.get("classification") == "infrastructure_error"
                        and row.get("terminal_status") == "failed"
                        and (
                            row.get("pre_result_quota_failure_verified") is True
                            or row.get("pre_result_auth_failure_verified") is True
                            or (
                                row.get("pre_result_unattributed_failure_verified") is True
                                and row.get("review_provider_family") == "anthropic"
                                and row.get("pre_result_auth_failure_verified") is False
                                and row.get("pre_result_quota_failure_verified") is False
                            )
                        )
                        and row.get("review_role_verified") is True
                        and row.get("review_route_verified") is True
                        and row.get("independence_verified") is True
                        and isinstance(row.get("review_role_receipt_sha256"), str)
                        and _SHA256_RE.fullmatch(row["review_role_receipt_sha256"]) is not None
                    )
                )
                for row in rows
            )
        ):
            continue
        eligible[name] = {str(row["unit"]) for row in rows}

    ignored: list[str] = []
    blocking: list[str] = []
    for error in raw_errors:
        slot_error = error.split(":", 2)
        if (
            len(slot_error) == 2
            and slot_error[0] in {
                "decision_review_slot_without_pass",
                "decision_review_named_provider_slot_without_independent_pass",
            }
            and slot_error[1] in eligible
        ):
            ignored.append(error)
        elif (
            len(slot_error) == 3
            and slot_error[0] == "decision_review_infrastructure_not_superseded"
            and slot_error[1] in eligible
            and slot_error[2] in eligible[slot_error[1]]
        ):
            ignored.append(error)
        else:
            blocking.append(error)
    return {
        "errors": blocking,
        "ignored_unavailable": ignored,
        "status": (
            "blocked" if blocking else "optional_unavailable" if ignored
            else reconciliation.get("status")
        ),
    }


INDEPENDENT_REVIEW_SLOT_PREFIX = "independent-"


def independent_review_reconciliation_summary(
    reconciliation: Any,
) -> dict[str, Any]:
    """Project role- and route-proven decision-bound review PASS evidence."""
    errors: list[str] = []
    admissible_slots: list[str] = []
    ignored_pass_slots: list[str] = []
    unverified_pass_slots: list[str] = []
    independent_pass_count = 0
    total_pass_count = 0
    if not isinstance(reconciliation, dict):
        return {
            "admissible_slots": [],
            "admissible_slot_count": 0,
            "ignored_pass_slots": [],
            "unverified_pass_slots": [],
            "pass_count": 0,
            "total_pass_count": 0,
            "errors": ["independent_review_reconciliation_invalid"],
        }
    slots = reconciliation.get("slots")
    if not isinstance(slots, list):
        errors.append("independent_review_slots_invalid")
        slots = []
    for item in slots:
        if not isinstance(item, dict):
            errors.append("independent_review_slot_record_invalid")
            continue
        slot = item.get("slot")
        pass_count = item.get("pass_count")
        proven_count = item.get("independent_pass_count", 0)
        if not isinstance(slot, str) or not slot:
            errors.append("independent_review_slot_name_invalid")
            continue
        if (
            isinstance(pass_count, bool)
            or not isinstance(pass_count, int)
            or pass_count < 0
        ):
            errors.append(f"independent_review_slot_pass_count_invalid:{slot}")
            continue
        if (
            isinstance(proven_count, bool)
            or not isinstance(proven_count, int)
            or proven_count < 0
            or proven_count > pass_count
        ):
            errors.append(f"independent_review_slot_proven_pass_count_invalid:{slot}")
            continue
        total_pass_count += pass_count
        if slot.startswith(INDEPENDENT_REVIEW_SLOT_PREFIX):
            if proven_count:
                admissible_slots.append(slot)
                independent_pass_count += proven_count
            if pass_count > proven_count:
                unverified_pass_slots.append(slot)
        elif pass_count:
            ignored_pass_slots.append(slot)
    return {
        "admissible_slots": sorted(set(admissible_slots)),
        "admissible_slot_count": len(set(admissible_slots)),
        "ignored_pass_slots": sorted(set(ignored_pass_slots)),
        "unverified_pass_slots": sorted(set(unverified_pass_slots)),
        "pass_count": independent_pass_count,
        "total_pass_count": total_pass_count,
        "errors": sorted(set(errors)),
    }


def issue_server_task_lease_delegation(
    actor_identity: dict[str, Any],
    task_evidence: dict[str, Any],
    *,
    captain_request_sha256_value: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    actor = verify_server_runtime_actor_identity(actor_identity, now_unix=now_unix)
    if _SHA256_RE.fullmatch(captain_request_sha256_value) is None:
        raise ValueError("captain request digest is invalid")
    expected_evidence_keys = {
        "schema_version",
        "kind",
        "task_id",
        "lease_owner_id",
        "state",
        "attempt",
        "updated_at_unix",
        "resource_keys_sha256",
        "lease_bindings_sha256",
        "task_record_sha256",
        "resource_keys",
        "minimum_expires_at_unix",
        "observed_at_unix",
    }
    if not isinstance(task_evidence, dict) or set(task_evidence) != expected_evidence_keys:
        raise ValueError("task delegation evidence shape is invalid")
    if task_evidence.get("schema_version") != 1:
        raise ValueError("task delegation evidence schema is invalid")
    if task_evidence.get("kind") != "grabowski_live_task_lease_delegation_evidence":
        raise ValueError("task delegation evidence kind is invalid")
    task_id = task_evidence.get("task_id")
    lease_owner_id = task_evidence.get("lease_owner_id")
    if not isinstance(task_id, str) or re.fullmatch(r"[0-9a-f]{24}", task_id) is None:
        raise ValueError("task delegation task_id is invalid")
    if lease_owner_id != f"task:{task_id}":
        raise ValueError("task delegation lease owner is invalid")
    if task_evidence.get("state") != "running":
        raise ValueError("task delegation requires a running task")
    for field in ("attempt", "updated_at_unix", "observed_at_unix"):
        field_value = task_evidence.get(field)
        if not isinstance(field_value, int) or isinstance(field_value, bool) or field_value < 0:
            raise ValueError(f"task delegation {field} is invalid")
    resource_keys = task_evidence.get("resource_keys")
    if (
        not isinstance(resource_keys, list)
        or not resource_keys
        or len(resource_keys) > 64
        or any(not isinstance(key, str) or not key for key in resource_keys)
        or resource_keys != sorted(set(resource_keys))
    ):
        raise ValueError("task delegation resource keys are invalid")
    resource_keys_sha256 = _sha256_json(resource_keys)
    if task_evidence.get("resource_keys_sha256") != resource_keys_sha256:
        raise ValueError("task delegation resource key digest is invalid")
    lease_bindings_sha256 = task_evidence.get("lease_bindings_sha256")
    task_record_sha256 = task_evidence.get("task_record_sha256")
    if not isinstance(lease_bindings_sha256, str) or _SHA256_RE.fullmatch(lease_bindings_sha256) is None:
        raise ValueError("task delegation lease binding digest is invalid")
    if not isinstance(task_record_sha256, str) or _SHA256_RE.fullmatch(task_record_sha256) is None:
        raise ValueError("task delegation task record digest is invalid")
    task_binding = {
        "task_id": task_id,
        "lease_owner_id": lease_owner_id,
        "state": task_evidence["state"],
        "attempt": task_evidence["attempt"],
        "updated_at_unix": task_evidence["updated_at_unix"],
        "resource_keys_sha256": resource_keys_sha256,
        "lease_bindings_sha256": lease_bindings_sha256,
    }
    if _sha256_json(task_binding) != task_record_sha256:
        raise ValueError("task delegation task record digest does not match evidence")
    current = int(time.time()) if now_unix is None else int(now_unix)
    minimum_expiry = task_evidence.get("minimum_expires_at_unix")
    if not isinstance(minimum_expiry, int) or isinstance(minimum_expiry, bool):
        raise ValueError("task delegation minimum lease expiry is invalid")
    expires_at = min(
        current + _SERVER_TASK_DELEGATION_TTL_SECONDS,
        int(actor["expires_at_unix"]),
        minimum_expiry,
    )
    if expires_at <= current:
        raise ValueError("task delegation has no live validity window")
    payload: dict[str, Any] = {
        "schema_version": _SERVER_TASK_DELEGATION_SCHEMA_VERSION,
        "kind": _SERVER_TASK_DELEGATION_KIND,
        "actor_owner_id": actor["owner_id"],
        "actor_identity_sha256": actor["identity_sha256"],
        "task_id": task_id,
        "lease_owner_id": lease_owner_id,
        "task_record_sha256": task_record_sha256,
        "resource_keys": resource_keys,
        "resource_keys_sha256": resource_keys_sha256,
        "lease_bindings_sha256": lease_bindings_sha256,
        "captain_request_sha256": captain_request_sha256_value,
        "issued_at_unix": current,
        "expires_at_unix": expires_at,
    }
    payload["proof_sha256"] = hmac.new(
        _SERVER_ACTOR_SECRET,
        _canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return payload


def verify_server_task_lease_delegation(
    value: Any,
    *,
    actor_identity: dict[str, Any],
    captain_request_sha256_value: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    actor = verify_server_runtime_actor_identity(actor_identity, now_unix=now_unix)
    if not isinstance(value, dict) or set(value) != _SERVER_TASK_DELEGATION_KEYS:
        raise ValueError("server task lease delegation shape is invalid")
    if value.get("schema_version") != _SERVER_TASK_DELEGATION_SCHEMA_VERSION:
        raise ValueError("server task lease delegation schema is invalid")
    if value.get("kind") != _SERVER_TASK_DELEGATION_KIND:
        raise ValueError("server task lease delegation kind is invalid")
    task_id = value.get("task_id")
    lease_owner_id = value.get("lease_owner_id")
    if not isinstance(task_id, str) or re.fullmatch(r"[0-9a-f]{24}", task_id) is None:
        raise ValueError("server task lease delegation task_id is invalid")
    if lease_owner_id != f"task:{task_id}":
        raise ValueError("server task lease delegation owner is invalid")
    if value.get("actor_owner_id") != actor["owner_id"]:
        raise ValueError("server task lease delegation actor owner mismatch")
    if value.get("actor_identity_sha256") != actor["identity_sha256"]:
        raise ValueError("server task lease delegation actor identity mismatch")
    if value.get("captain_request_sha256") != captain_request_sha256_value:
        raise ValueError("server task lease delegation captain request mismatch")
    resource_keys = value.get("resource_keys")
    if (
        not isinstance(resource_keys, list)
        or not resource_keys
        or len(resource_keys) > 64
        or any(not isinstance(key, str) or not key for key in resource_keys)
        or resource_keys != sorted(set(resource_keys))
    ):
        raise ValueError("server task lease delegation resource keys are invalid")
    if value.get("resource_keys_sha256") != _sha256_json(resource_keys):
        raise ValueError("server task lease delegation resource key digest is invalid")
    for field in ("task_record_sha256", "lease_bindings_sha256"):
        field_value = value.get(field)
        if not isinstance(field_value, str) or _SHA256_RE.fullmatch(field_value) is None:
            raise ValueError(f"server task lease delegation {field} is invalid")
    issued_at = value.get("issued_at_unix")
    expires_at = value.get("expires_at_unix")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ValueError("server task lease delegation issue time is invalid")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ValueError("server task lease delegation expiry is invalid")
    if expires_at <= issued_at or expires_at - issued_at > _SERVER_TASK_DELEGATION_TTL_SECONDS:
        raise ValueError("server task lease delegation lifetime is invalid")
    current = int(time.time()) if now_unix is None else int(now_unix)
    if issued_at > current + 5 or expires_at < current:
        raise ValueError("server task lease delegation is not current")
    unsigned = {key: value[key] for key in value if key != "proof_sha256"}
    expected_proof = hmac.new(
        _SERVER_ACTOR_SECRET,
        _canonical_json(unsigned).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    proof = value.get("proof_sha256")
    if not isinstance(proof, str) or not hmac.compare_digest(proof, expected_proof):
        raise ValueError("server task lease delegation proof is invalid")
    return {
        "task_id": task_id,
        "lease_owner_id": lease_owner_id,
        "task_record_sha256": value["task_record_sha256"],
        "resource_keys": resource_keys,
        "resource_keys_sha256": value["resource_keys_sha256"],
        "lease_bindings_sha256": value["lease_bindings_sha256"],
        "captain_request_sha256": captain_request_sha256_value,
        "delegation_sha256": _sha256_json(value),
        "issued_at_unix": issued_at,
        "expires_at_unix": expires_at,
    }



def issue_server_operator_lease_delegation(
    actor_identity: dict[str, Any],
    lease_evidence: dict[str, Any],
    *,
    captain_request_sha256_value: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    actor = verify_server_runtime_actor_identity(actor_identity, now_unix=now_unix)
    if _SHA256_RE.fullmatch(captain_request_sha256_value) is None:
        raise ValueError("captain request digest is invalid")
    expected_evidence_keys = {
        "schema_version",
        "kind",
        "lease_owner_id",
        "resource_keys",
        "resource_keys_sha256",
        "lease_snapshots",
        "lease_bindings_sha256",
        "minimum_expires_at_unix",
        "observed_at_unix",
    }
    if not isinstance(lease_evidence, dict) or set(lease_evidence) != expected_evidence_keys:
        raise ValueError("Operator delegation evidence shape is invalid")
    if lease_evidence.get("schema_version") != 1:
        raise ValueError("Operator delegation evidence schema is invalid")
    if lease_evidence.get("kind") != "grabowski_live_operator_lease_delegation_evidence":
        raise ValueError("Operator delegation evidence kind is invalid")
    lease_owner_id = lease_evidence.get("lease_owner_id")
    if not isinstance(lease_owner_id, str) or _DIRECT_OPERATOR_OWNER_RE.fullmatch(lease_owner_id) is None:
        raise ValueError("Operator delegation lease owner is invalid")
    resource_keys = lease_evidence.get("resource_keys")
    if (
        not isinstance(resource_keys, list)
        or not resource_keys
        or len(resource_keys) > 64
        or any(not isinstance(key, str) or not key for key in resource_keys)
        or resource_keys != sorted(set(resource_keys))
    ):
        raise ValueError("Operator delegation resource keys are invalid")
    resource_keys_sha256 = _sha256_json(resource_keys)
    if lease_evidence.get("resource_keys_sha256") != resource_keys_sha256:
        raise ValueError("Operator delegation resource key digest is invalid")
    raw_snapshots = lease_evidence.get("lease_snapshots")
    if (
        not isinstance(raw_snapshots, list)
        or len(raw_snapshots) != len(resource_keys)
        or any(not isinstance(item, dict) or set(item) != _LEASE_SNAPSHOT_KEYS for item in raw_snapshots)
    ):
        raise ValueError("Operator delegation lease snapshots are invalid")
    lease_snapshots = [dict(item) for item in raw_snapshots]
    if [item["resource_key"] for item in lease_snapshots] != resource_keys:
        raise ValueError("Operator delegation lease snapshot keys are invalid")
    if any(item["owner_id"] != lease_owner_id for item in lease_snapshots):
        raise ValueError("Operator delegation lease snapshot owner mismatch")
    for snapshot in lease_snapshots:
        if not isinstance(snapshot["metadata_sha256"], str) or _SHA256_RE.fullmatch(snapshot["metadata_sha256"]) is None:
            raise ValueError("Operator delegation metadata digest is invalid")
        for field in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
            value = snapshot[field]
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"Operator delegation {field} is invalid")
    lease_bindings_sha256 = _sha256_json(lease_snapshots)
    if lease_evidence.get("lease_bindings_sha256") != lease_bindings_sha256:
        raise ValueError("Operator delegation lease binding digest is invalid")
    current = int(time.time()) if now_unix is None else int(now_unix)
    minimum_expiry = lease_evidence.get("minimum_expires_at_unix")
    observed_at = lease_evidence.get("observed_at_unix")
    if not isinstance(minimum_expiry, int) or isinstance(minimum_expiry, bool):
        raise ValueError("Operator delegation minimum lease expiry is invalid")
    if not isinstance(observed_at, int) or isinstance(observed_at, bool) or observed_at < 0:
        raise ValueError("Operator delegation observation time is invalid")
    expires_at = min(
        current + _SERVER_OPERATOR_DELEGATION_TTL_SECONDS,
        int(actor["expires_at_unix"]),
        minimum_expiry,
    )
    if expires_at <= current:
        raise ValueError("Operator delegation has no live validity window")
    payload: dict[str, Any] = {
        "schema_version": _SERVER_OPERATOR_DELEGATION_SCHEMA_VERSION,
        "kind": _SERVER_OPERATOR_DELEGATION_KIND,
        "actor_owner_id": actor["owner_id"],
        "actor_identity_sha256": actor["identity_sha256"],
        "lease_owner_id": lease_owner_id,
        "resource_keys": resource_keys,
        "resource_keys_sha256": resource_keys_sha256,
        "lease_snapshots": lease_snapshots,
        "lease_bindings_sha256": lease_bindings_sha256,
        "captain_request_sha256": captain_request_sha256_value,
        "issued_at_unix": current,
        "expires_at_unix": expires_at,
    }
    payload["proof_sha256"] = hmac.new(
        _SERVER_ACTOR_SECRET,
        _canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return payload


def verify_server_operator_lease_delegation(
    value: Any,
    *,
    actor_identity: dict[str, Any],
    captain_request_sha256_value: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    actor = verify_server_runtime_actor_identity(actor_identity, now_unix=now_unix)
    if not isinstance(value, dict) or set(value) != _SERVER_OPERATOR_DELEGATION_KEYS:
        raise ValueError("server Operator lease delegation shape is invalid")
    if value.get("schema_version") != _SERVER_OPERATOR_DELEGATION_SCHEMA_VERSION:
        raise ValueError("server Operator lease delegation schema is invalid")
    if value.get("kind") != _SERVER_OPERATOR_DELEGATION_KIND:
        raise ValueError("server Operator lease delegation kind is invalid")
    lease_owner_id = value.get("lease_owner_id")
    if not isinstance(lease_owner_id, str) or _DIRECT_OPERATOR_OWNER_RE.fullmatch(lease_owner_id) is None:
        raise ValueError("server Operator lease delegation owner is invalid")
    if value.get("actor_owner_id") != actor["owner_id"]:
        raise ValueError("server Operator lease delegation actor owner mismatch")
    if value.get("actor_identity_sha256") != actor["identity_sha256"]:
        raise ValueError("server Operator lease delegation actor identity mismatch")
    if value.get("captain_request_sha256") != captain_request_sha256_value:
        raise ValueError("server Operator lease delegation captain request mismatch")
    resource_keys = value.get("resource_keys")
    if (
        not isinstance(resource_keys, list)
        or not resource_keys
        or len(resource_keys) > 64
        or any(not isinstance(key, str) or not key for key in resource_keys)
        or resource_keys != sorted(set(resource_keys))
        or value.get("resource_keys_sha256") != _sha256_json(resource_keys)
    ):
        raise ValueError("server Operator lease delegation resource keys are invalid")
    raw_snapshots = value.get("lease_snapshots")
    if (
        not isinstance(raw_snapshots, list)
        or len(raw_snapshots) != len(resource_keys)
        or any(not isinstance(item, dict) or set(item) != _LEASE_SNAPSHOT_KEYS for item in raw_snapshots)
    ):
        raise ValueError("server Operator lease delegation snapshots are invalid")
    lease_snapshots = [dict(item) for item in raw_snapshots]
    if [item["resource_key"] for item in lease_snapshots] != resource_keys:
        raise ValueError("server Operator lease delegation snapshot keys are invalid")
    if any(item["owner_id"] != lease_owner_id for item in lease_snapshots):
        raise ValueError("server Operator lease delegation snapshot owner mismatch")
    if value.get("lease_bindings_sha256") != _sha256_json(lease_snapshots):
        raise ValueError("server Operator lease delegation binding digest is invalid")
    issued_at = value.get("issued_at_unix")
    expires_at = value.get("expires_at_unix")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ValueError("server Operator lease delegation issue time is invalid")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ValueError("server Operator lease delegation expiry is invalid")
    if expires_at <= issued_at or expires_at - issued_at > _SERVER_OPERATOR_DELEGATION_TTL_SECONDS:
        raise ValueError("server Operator lease delegation lifetime is invalid")
    current = int(time.time()) if now_unix is None else int(now_unix)
    if issued_at > current + 5 or expires_at < current:
        raise ValueError("server Operator lease delegation is not current")
    unsigned = {key: value[key] for key in value if key != "proof_sha256"}
    expected_proof = hmac.new(
        _SERVER_ACTOR_SECRET,
        _canonical_json(unsigned).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    proof = value.get("proof_sha256")
    if not isinstance(proof, str) or not hmac.compare_digest(proof, expected_proof):
        raise ValueError("server Operator lease delegation proof is invalid")
    return {
        "lease_owner_id": lease_owner_id,
        "resource_keys": resource_keys,
        "resource_keys_sha256": value["resource_keys_sha256"],
        "lease_snapshots": lease_snapshots,
        "lease_bindings_sha256": value["lease_bindings_sha256"],
        "captain_request_sha256": captain_request_sha256_value,
        "delegation_sha256": _sha256_json(value),
        "issued_at_unix": issued_at,
        "expires_at_unix": expires_at,
    }


def issue_server_bureau_run_lease_delegation(
    actor_identity: dict[str, Any],
    lease_evidence: dict[str, Any],
    *,
    captain_request_sha256_value: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    actor = verify_server_runtime_actor_identity(actor_identity, now_unix=now_unix)
    if _SHA256_RE.fullmatch(captain_request_sha256_value) is None:
        raise ValueError("captain request digest is invalid")
    expected_evidence_keys = {
        "schema_version", "kind", "run_id", "task_id", "worker_id",
        "lease_owner_id", "resource_keys", "resource_keys_sha256",
        "lease_snapshots", "lease_bindings_sha256", "coordination_sha256",
        "minimum_expires_at_unix", "observed_at_unix",
    }
    if not isinstance(lease_evidence, dict) or set(lease_evidence) != expected_evidence_keys:
        raise ValueError("Bureau delegation evidence shape is invalid")
    if lease_evidence.get("schema_version") != 1 or lease_evidence.get("kind") != "grabowski_live_bureau_run_lease_delegation_evidence":
        raise ValueError("Bureau delegation evidence contract is invalid")
    run_id = lease_evidence.get("run_id")
    if not isinstance(run_id, str) or _BUREAU_RUN_RE.fullmatch(run_id) is None:
        raise ValueError("Bureau delegation run_id is invalid")
    lease_owner_id = lease_evidence.get("lease_owner_id")
    if lease_owner_id != f"bureau-run:{run_id}":
        raise ValueError("Bureau delegation lease owner is invalid")
    task_id = lease_evidence.get("task_id")
    worker_id = lease_evidence.get("worker_id")
    if not isinstance(task_id, str) or not task_id or not isinstance(worker_id, str) or not worker_id:
        raise ValueError("Bureau delegation task/worker binding is invalid")
    resource_keys = lease_evidence.get("resource_keys")
    if (not isinstance(resource_keys, list) or not resource_keys or len(resource_keys) > 64
        or any(not isinstance(key, str) or not key for key in resource_keys)
        or resource_keys != sorted(set(resource_keys))):
        raise ValueError("Bureau delegation resource keys are invalid")
    if lease_evidence.get("resource_keys_sha256") != _sha256_json(resource_keys):
        raise ValueError("Bureau delegation resource key digest is invalid")
    raw_snapshots = lease_evidence.get("lease_snapshots")
    if (not isinstance(raw_snapshots, list) or len(raw_snapshots) != len(resource_keys)
        or any(not isinstance(item, dict) or set(item) != _LEASE_SNAPSHOT_KEYS for item in raw_snapshots)):
        raise ValueError("Bureau delegation lease snapshots are invalid")
    snapshots = [dict(item) for item in raw_snapshots]
    if [item["resource_key"] for item in snapshots] != resource_keys or any(
        item["owner_id"] != lease_owner_id for item in snapshots
    ):
        raise ValueError("Bureau delegation lease snapshot binding is invalid")
    for snapshot in snapshots:
        if (
            not isinstance(snapshot["metadata_sha256"], str)
            or _SHA256_RE.fullmatch(snapshot["metadata_sha256"]) is None
        ):
            raise ValueError("Bureau delegation metadata digest is invalid")
        for field in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
            field_value = snapshot[field]
            if (
                not isinstance(field_value, int)
                or isinstance(field_value, bool)
                or field_value < 0
            ):
                raise ValueError(f"Bureau delegation {field} is invalid")
    if lease_evidence.get("lease_bindings_sha256") != _sha256_json(snapshots):
        raise ValueError("Bureau delegation lease binding digest is invalid")
    coordination_sha256 = lease_evidence.get("coordination_sha256")
    if not isinstance(coordination_sha256, str) or _SHA256_RE.fullmatch(coordination_sha256) is None:
        raise ValueError("Bureau delegation coordination digest is invalid")
    current = int(time.time()) if now_unix is None else int(now_unix)
    minimum_expiry = lease_evidence.get("minimum_expires_at_unix")
    observed_at = lease_evidence.get("observed_at_unix")
    if (
        not isinstance(minimum_expiry, int)
        or isinstance(minimum_expiry, bool)
        or minimum_expiry != min(item["expires_at_unix"] for item in snapshots)
    ):
        raise ValueError("Bureau delegation minimum lease expiry is invalid")
    if (
        not isinstance(observed_at, int)
        or isinstance(observed_at, bool)
        or observed_at < 0
        or observed_at > current + 5
    ):
        raise ValueError("Bureau delegation observation time is invalid")
    expires_at = min(current + _SERVER_BUREAU_DELEGATION_TTL_SECONDS, int(actor["expires_at_unix"]), minimum_expiry)
    if expires_at <= current:
        raise ValueError("Bureau delegation has no live validity window")
    payload = {
        "schema_version": _SERVER_BUREAU_DELEGATION_SCHEMA_VERSION,
        "kind": _SERVER_BUREAU_DELEGATION_KIND,
        "actor_owner_id": actor["owner_id"],
        "actor_identity_sha256": actor["identity_sha256"],
        "run_id": run_id,
        "task_id": task_id,
        "worker_id": worker_id,
        "lease_owner_id": lease_owner_id,
        "resource_keys": resource_keys,
        "resource_keys_sha256": lease_evidence["resource_keys_sha256"],
        "lease_snapshots": snapshots,
        "lease_bindings_sha256": lease_evidence["lease_bindings_sha256"],
        "coordination_sha256": coordination_sha256,
        "captain_request_sha256": captain_request_sha256_value,
        "issued_at_unix": current,
        "expires_at_unix": expires_at,
    }
    payload["proof_sha256"] = hmac.new(_SERVER_ACTOR_SECRET, _canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()
    return payload


def verify_server_bureau_run_lease_delegation(
    value: Any,
    *,
    actor_identity: dict[str, Any],
    captain_request_sha256_value: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    actor = verify_server_runtime_actor_identity(actor_identity, now_unix=now_unix)
    if not isinstance(value, dict) or set(value) != _SERVER_BUREAU_DELEGATION_KEYS:
        raise ValueError("server Bureau lease delegation shape is invalid")
    if value.get("schema_version") != _SERVER_BUREAU_DELEGATION_SCHEMA_VERSION or value.get("kind") != _SERVER_BUREAU_DELEGATION_KIND:
        raise ValueError("server Bureau lease delegation contract is invalid")
    run_id = value.get("run_id")
    if not isinstance(run_id, str) or _BUREAU_RUN_RE.fullmatch(run_id) is None or value.get("lease_owner_id") != f"bureau-run:{run_id}":
        raise ValueError("server Bureau lease delegation owner is invalid")
    if value.get("actor_owner_id") != actor["owner_id"] or value.get("actor_identity_sha256") != actor["identity_sha256"]:
        raise ValueError("server Bureau lease delegation actor mismatch")
    if value.get("captain_request_sha256") != captain_request_sha256_value:
        raise ValueError("server Bureau lease delegation captain request mismatch")
    resource_keys = value.get("resource_keys")
    if (not isinstance(resource_keys, list) or not resource_keys or len(resource_keys) > 64
        or resource_keys != sorted(set(resource_keys)) or value.get("resource_keys_sha256") != _sha256_json(resource_keys)):
        raise ValueError("server Bureau lease delegation resource keys are invalid")
    snapshots = value.get("lease_snapshots")
    if (
        not isinstance(snapshots, list)
        or len(snapshots) != len(resource_keys)
        or any(
            not isinstance(item, dict) or set(item) != _LEASE_SNAPSHOT_KEYS
            for item in snapshots
        )
        or [item["resource_key"] for item in snapshots] != resource_keys
        or any(item["owner_id"] != value["lease_owner_id"] for item in snapshots)
        or value.get("lease_bindings_sha256") != _sha256_json(snapshots)
    ):
        raise ValueError("server Bureau lease delegation snapshots are invalid")
    for snapshot in snapshots:
        if (
            not isinstance(snapshot["metadata_sha256"], str)
            or _SHA256_RE.fullmatch(snapshot["metadata_sha256"]) is None
        ):
            raise ValueError("server Bureau lease delegation metadata digest is invalid")
        for field in ("acquired_at_unix", "updated_at_unix", "expires_at_unix"):
            field_value = snapshot[field]
            if (
                not isinstance(field_value, int)
                or isinstance(field_value, bool)
                or field_value < 0
            ):
                raise ValueError(f"server Bureau lease delegation {field} is invalid")
    coordination_sha256 = value.get("coordination_sha256")
    if not isinstance(coordination_sha256, str) or _SHA256_RE.fullmatch(coordination_sha256) is None:
        raise ValueError("server Bureau lease delegation coordination digest is invalid")
    issued_at = value.get("issued_at_unix")
    expires_at = value.get("expires_at_unix")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool) or not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ValueError("server Bureau lease delegation timing is invalid")
    if (
        expires_at <= issued_at
        or expires_at - issued_at > _SERVER_BUREAU_DELEGATION_TTL_SECONDS
        or expires_at > min(item["expires_at_unix"] for item in snapshots)
    ):
        raise ValueError("server Bureau lease delegation lifetime is invalid")
    current = int(time.time()) if now_unix is None else int(now_unix)
    if issued_at > current + 5 or expires_at < current:
        raise ValueError("server Bureau lease delegation is not current")
    unsigned = {key: value[key] for key in value if key != "proof_sha256"}
    expected_proof = hmac.new(_SERVER_ACTOR_SECRET, _canonical_json(unsigned).encode("utf-8"), hashlib.sha256).hexdigest()
    proof = value.get("proof_sha256")
    if not isinstance(proof, str) or not hmac.compare_digest(proof, expected_proof):
        raise ValueError("server Bureau lease delegation proof is invalid")
    return {
        "run_id": run_id,
        "task_id": value["task_id"],
        "worker_id": value["worker_id"],
        "lease_owner_id": value["lease_owner_id"],
        "resource_keys": list(resource_keys),
        "resource_keys_sha256": value["resource_keys_sha256"],
        "lease_snapshots": [dict(item) for item in snapshots],
        "lease_bindings_sha256": value["lease_bindings_sha256"],
        "coordination_sha256": coordination_sha256,
        "captain_request_sha256": captain_request_sha256_value,
        "delegation_sha256": _sha256_json(value),
        "issued_at_unix": issued_at,
        "expires_at_unix": expires_at,
    }

def _merge_guard_identifier(namespace: str, value: str) -> str:
    if not isinstance(namespace, str) or not namespace:
        raise ValueError("merge guard identifier namespace is required")
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("merge guard identifier value is invalid")
    digest = hashlib.sha256(
        namespace.encode("utf-8") + b"\x00" + value.encode("utf-8")
    ).hexdigest()
    return f"{namespace}-{digest}"


def merge_guard_repository_root(repo_path: Path) -> Path:
    completed = subprocess.run(
        [
            grabowski_git_ssh.trusted_git_cli_path(),
            "-C",
            str(repo_path),
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=10,
        env={
            "HOME": str(Path.home()),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        },
    )
    if completed.returncode != 0:
        raise RuntimeError("merge guard cannot resolve Git common directory")
    common_dir = Path(completed.stdout.strip()).resolve()
    if common_dir.name != ".git" or not common_dir.is_dir():
        raise RuntimeError("merge guard Git common directory is not a canonical .git directory")
    repository = common_dir.parent.resolve()
    if not repository.is_dir():
        raise RuntimeError("merge guard canonical repository root is unavailable")
    return repository


def _merge_guard_github_repository_identity(remote: str) -> str:
    if not isinstance(remote, str):
        raise RuntimeError("merge guard origin remote is not text")
    value = remote.strip()
    if not value or "\x00" in value or value != remote.strip("\r\n"):
        raise RuntimeError("merge guard origin remote is not canonical")
    path: str | None = None
    if "://" in value:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"git", "http", "https", "ssh"}
            or (parsed.hostname or "").lower() != "github.com"
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError("merge guard origin remote is not a canonical GitHub URL")
        path = parsed.path
    else:
        match = _GITHUB_SCP_REMOTE_RE.fullmatch(value)
        if match is not None:
            path = match.group("path")
    if path is None:
        raise RuntimeError("merge guard origin remote does not identify GitHub owner/repository")
    identity = path.strip("/")
    if identity.endswith(".git"):
        identity = identity[:-4]
    if _GITHUB_REPOSITORY_RE.fullmatch(identity) is None:
        raise RuntimeError("merge guard origin remote owner/repository identity is invalid")
    return identity


def merge_guard_repository_identity(repo_path: Path) -> tuple[Path, str]:
    repository = merge_guard_repository_root(repo_path)
    completed = subprocess.run(
        [grabowski_git_ssh.trusted_git_cli_path(), "-C", str(repository), "remote", "get-url", "origin"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=10,
        env={
            "HOME": str(Path.home()),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        },
    )
    if completed.returncode != 0:
        raise RuntimeError("merge guard cannot read canonical origin remote")
    return repository, _merge_guard_github_repository_identity(completed.stdout)


def resolve_captain_merge_repository(
    repo_path: Path,
    *,
    repo_slug: str,
    allow_canonical_fallback: bool,
) -> tuple[Path, str]:
    if not isinstance(repo_slug, str) or _GITHUB_REPOSITORY_RE.fullmatch(repo_slug) is None:
        raise RuntimeError("merge guard target repository slug is invalid")
    repository_name = repo_slug.split("/", 1)[1]
    canonical_candidate = (Path.home() / "repos" / repository_name).resolve()
    canonical_root: Path | None = None
    if canonical_candidate.is_dir():
        canonical_root, canonical_identity = merge_guard_repository_identity(
            canonical_candidate
        )
        if canonical_identity.casefold() != repo_slug.casefold():
            raise RuntimeError("merge guard canonical checkout origin does not match target repository")

    try:
        requested_root, requested_identity = merge_guard_repository_identity(repo_path)
    except RuntimeError:
        if allow_canonical_fallback and canonical_root is not None:
            return canonical_root, "canonical-target-fallback"
        raise
    if requested_identity.casefold() != repo_slug.casefold():
        raise RuntimeError("merge guard requested checkout origin does not match target repository")
    if canonical_root is not None and requested_root != canonical_root:
        raise RuntimeError("merge guard requested checkout is not the canonical repository common-dir")
    return requested_root, "requested-target-bound"


def merge_guard_resource_keys(
    repo_path: Path,
    *,
    repo_slug: str,
    pr_number: int,
    base: str,
    head: str,
) -> list[str]:
    repository_id = _merge_guard_identifier("repository", repo_slug.lower())
    base_branch_id = _merge_guard_identifier("branch", base)
    head_branch_id = _merge_guard_identifier("branch", head)
    return sorted(
        {
            f"component:github-repository:{repository_id}",
            f"component:github-branch:{repository_id}:{base_branch_id}",
            f"component:github-branch:{repository_id}:{head_branch_id}",
            f"service:github-main:{repository_id}",
            f"service:github-pr:{repository_id}:{pr_number}",
            f"gate:github-merge:{repository_id}:{base_branch_id}",
            f"deployment:github:{repository_id}:{base_branch_id}",
        }
    )


def _merge_guard_git_environment() -> dict[str, str]:
    return {
        "HOME": str(Path.home()),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_GRAFT_FILE": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }


def _merge_guard_local_git_bytes(
    repo_path: Path, args: list[str], *, timeout: int = 30
) -> dict[str, Any]:
    completed = subprocess.run(
        [
            grabowski_git_ssh.trusted_git_cli_path(),
            "-C",
            str(repo_path),
            "-c",
            "core.pager=cat",
            "-c",
            "diff.external=",
            "-c",
            "diff.trustExitCode=false",
            *args,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=timeout,
        env=_merge_guard_git_environment(),
    )
    return {
        "returncode": completed.returncode,
        "stdout_bytes": completed.stdout,
        "stderr_bytes": completed.stderr,
    }


def _merge_guard_commit_probe(
    repo_path: Path, sha: str
) -> tuple[bool, dict[str, Any]]:
    info: dict[str, Any] = {"sha": sha}
    if not isinstance(sha, str) or _SHA40_RE.fullmatch(sha) is None:
        info["returncode"] = None
        info["valid"] = False
        return False, info
    try:
        result = _merge_guard_local_git_bytes(
            repo_path, ["cat-file", "-e", f"{sha}^{{commit}}"]
        )
    except (OSError, subprocess.SubprocessError) as exc:
        info.update({"returncode": None, "error_class": type(exc).__name__})
        return False, info
    stderr = result["stderr_bytes"]
    info.update(
        {
            "returncode": result["returncode"],
            "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
        }
    )
    return result["returncode"] == 0, info


def _merge_guard_shallow_state(repo_path: Path) -> tuple[bool | None, list[str]]:
    """Probe full-history availability using the same isolated Git environment."""
    try:
        result = _merge_guard_local_git_bytes(
            repo_path, ["rev-parse", "--is-shallow-repository"]
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, [f"merge_guard_shallow_probe_exception:{type(exc).__name__}"]
    if result["returncode"] != 0:
        return None, ["merge_guard_shallow_probe_failed"]
    value = result["stdout_bytes"].strip()
    if value not in {b"true", b"false"}:
        return None, ["merge_guard_shallow_probe_invalid"]
    return value == b"true", []


def _merge_guard_ensure_pr_objects(
    repo_path: Path,
    *,
    base_branch: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
) -> tuple[dict[str, Any], list[str]]:
    receipt: dict[str, Any] = {
        "source": "local-git-object-availability",
        "base_sha": base_sha,
        "head_sha": head_sha,
        "fetch_attempted": False,
    }
    if (
        not isinstance(base_branch, str)
        or not base_branch
        or "\x00" in base_branch
        or not isinstance(pr_number, int)
        or isinstance(pr_number, bool)
        or pr_number < 1
        or not isinstance(base_sha, str)
        or _SHA40_RE.fullmatch(base_sha) is None
        or not isinstance(head_sha, str)
        or _SHA40_RE.fullmatch(head_sha) is None
    ):
        return receipt, ["merge_guard_pr_object_binding_invalid"]

    base_present, base_probe = _merge_guard_commit_probe(repo_path, base_sha)
    head_present, head_probe = _merge_guard_commit_probe(repo_path, head_sha)
    receipt["before"] = {"base": base_probe, "head": head_probe}
    shallow_before, shallow_errors = _merge_guard_shallow_state(repo_path)
    if shallow_errors:
        return receipt, shallow_errors
    receipt["shallow_before"] = shallow_before
    receipt["unshallow_attempted"] = bool(shallow_before)
    if base_present and head_present and not shallow_before:
        receipt["shallow_after"] = False
        receipt["available"] = True
        return receipt, []

    base_ref = f"refs/heads/{base_branch}"
    pr_head_ref = f"refs/pull/{pr_number}/head"
    fetch_args = [
        "-c",
        "remote.origin.uploadpack=git-upload-pack",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=never",
        "fetch",
        *(["--unshallow"] if shallow_before else []),
        "--no-tags",
        "--no-write-fetch-head",
        "--no-recurse-submodules",
        "--",
        "origin",
        base_ref,
        pr_head_ref,
    ]
    receipt["fetch_attempted"] = True
    receipt["fetch_refs"] = [base_ref, pr_head_ref]
    try:
        fetched = _merge_guard_local_git_bytes(repo_path, fetch_args, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        receipt["fetch"] = {"returncode": None, "error_class": type(exc).__name__}
        return receipt, [f"merge_guard_pr_object_fetch_exception:{type(exc).__name__}"]
    fetch_stdout = fetched["stdout_bytes"]
    fetch_stderr = fetched["stderr_bytes"]
    receipt["fetch"] = {
        "returncode": fetched["returncode"],
        "stdout_sha256": hashlib.sha256(fetch_stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(fetch_stderr).hexdigest(),
    }
    if fetched["returncode"] != 0:
        return receipt, ["merge_guard_pr_object_fetch_failed"]

    shallow_after, shallow_errors = _merge_guard_shallow_state(repo_path)
    receipt["shallow_after"] = shallow_after
    if shallow_errors:
        return receipt, shallow_errors
    if shallow_after:
        return receipt, ["merge_guard_pr_history_still_shallow_after_fetch"]

    base_present, base_probe = _merge_guard_commit_probe(repo_path, base_sha)
    head_present, head_probe = _merge_guard_commit_probe(repo_path, head_sha)
    receipt["after"] = {"base": base_probe, "head": head_probe}
    receipt["available"] = base_present and head_present
    errors: list[str] = []
    if not base_present:
        errors.append("merge_guard_base_object_unavailable_after_fetch")
    if not head_present:
        errors.append("merge_guard_head_object_unavailable_after_fetch")
    return receipt, errors


def _merge_guard_diff_contains_binary_metadata(diff_bytes: bytes) -> bool:
    return _MERGE_GUARD_BINARY_DIFF_RE.search(diff_bytes) is not None


def _merge_guard_unique_merge_base(
    repo_path: Path, *, base_sha: str, head_sha: str
) -> tuple[str | None, list[str]]:
    """Bind the local PR diff to its unique GitHub-compatible merge base."""
    try:
        result = _merge_guard_local_git_bytes(
            repo_path, ["merge-base", "--all", base_sha, head_sha]
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, [f"merge_guard_local_merge_base_exception:{type(exc).__name__}"]
    if result["returncode"] != 0:
        return None, ["merge_guard_local_merge_base_failed"]
    values = result["stdout_bytes"].splitlines()
    if len(values) != 1 or _SHA40_RE.fullmatch(
        values[0].decode("ascii", errors="replace")
    ) is None:
        return None, ["merge_guard_local_merge_base_missing_or_ambiguous"]
    return values[0].decode("ascii"), []


def _merge_guard_local_changed_paths(
    repo_path: Path, *, base_sha: str, head_sha: str
) -> tuple[list[str], dict[str, Any], list[str]]:
    info: dict[str, Any] = {
        "source": "local-bound-git-name-only",
        "base_sha": base_sha,
        "head_sha": head_sha,
    }
    if (
        not isinstance(base_sha, str)
        or not isinstance(head_sha, str)
        or _SHA40_RE.fullmatch(base_sha) is None
        or _SHA40_RE.fullmatch(head_sha) is None
    ):
        return [], info, ["merge_guard_local_changed_paths_revision_invalid"]
    merge_base, merge_base_errors = _merge_guard_unique_merge_base(
        repo_path, base_sha=base_sha, head_sha=head_sha
    )
    if merge_base_errors or merge_base is None:
        return [], info, merge_base_errors
    info["merge_base_sha"] = merge_base
    try:
        result = _merge_guard_local_git_bytes(
            repo_path,
            [
                "diff",
                "--name-only",
                "-z",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--ignore-submodules=none",
                merge_base,
                head_sha,
                "--",
            ],
        )
    except (OSError, subprocess.SubprocessError) as exc:
        info["error_class"] = type(exc).__name__
        return [], info, [f"merge_guard_local_changed_paths_exception:{type(exc).__name__}"]
    stdout = result["stdout_bytes"]
    stderr = result["stderr_bytes"]
    info.update(
        {
            "returncode": result["returncode"],
            "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
            "stdout_bytes": len(stdout),
        }
    )
    if result["returncode"] != 0:
        return [], info, ["merge_guard_local_changed_paths_failed"]
    if len(stdout) > _MERGE_GUARD_MAX_CHANGED_PATH_BYTES:
        return [], info, ["merge_guard_local_changed_paths_exceed_byte_limit"]
    raw_paths = stdout.split(b"\x00")
    if raw_paths and raw_paths[-1] == b"":
        raw_paths.pop()
    paths: list[str] = []
    for index, raw_path in enumerate(raw_paths):
        try:
            path = raw_path.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return [], info, [f"merge_guard_local_changed_path_not_utf8:{index}"]
        if (
            not path
            or path.startswith("/")
            or "\x00" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
            or len(path.encode("utf-8")) > _MERGE_GUARD_MAX_SINGLE_CHANGED_PATH_BYTES
        ):
            return [], info, [f"merge_guard_local_changed_path_invalid:{index}"]
        paths.append(path)
    if len(paths) != len(set(paths)):
        return [], info, ["merge_guard_local_changed_paths_duplicate"]
    if len(paths) > _MERGE_GUARD_MAX_CHANGED_PATHS:
        return [], info, ["merge_guard_local_changed_paths_exceed_entry_limit"]
    return sorted(paths), info, []


def _merge_guard_local_diff_bytes(
    repo_path: Path, *, base_sha: str, head_sha: str
) -> tuple[bytes, dict[str, Any], list[str]]:
    info: dict[str, Any] = {
        "source": "local-bound-git-diff",
        "base_sha": base_sha,
        "head_sha": head_sha,
    }
    if (
        not isinstance(base_sha, str)
        or not isinstance(head_sha, str)
        or _SHA40_RE.fullmatch(base_sha) is None
        or _SHA40_RE.fullmatch(head_sha) is None
    ):
        return b"", info, ["merge_guard_local_diff_revision_invalid"]
    merge_base, merge_base_errors = _merge_guard_unique_merge_base(
        repo_path, base_sha=base_sha, head_sha=head_sha
    )
    if merge_base_errors or merge_base is None:
        return b"", info, merge_base_errors
    info["merge_base_sha"] = merge_base
    try:
        bounded = bound_local_pr_git_diff(
            repo_path, merge_base=merge_base, head=head_sha,
            timeout=60, max_diff_bytes=_MERGE_GUARD_MAX_DIFF_BYTES,
        )
    except (OSError, subprocess.SubprocessError, BoundLocalDiffError) as exc:
        info["error_class"] = type(exc).__name__
        return b"", info, [f"merge_guard_local_diff_exception:{type(exc).__name__}"]
    result = {"returncode": 0, "stdout_bytes": bounded, "stderr_bytes": b""}
    stdout = result["stdout_bytes"]
    stderr = result["stderr_bytes"]
    info.update(
        {
            "returncode": result["returncode"],
            "raw_sha256": hashlib.sha256(stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
            "source_bytes": len(stdout),
        }
    )
    if result["returncode"] != 0:
        return b"", info, ["merge_guard_local_diff_failed"]
    if not stdout:
        return b"", info, ["merge_guard_local_diff_empty"]
    if len(stdout) > _MERGE_GUARD_MAX_DIFF_BYTES:
        return b"", info, ["merge_guard_local_diff_exceeds_byte_limit"]
    if _merge_guard_diff_contains_binary_metadata(stdout):
        if re.search(rb"(?m)^GIT binary patch\r?$", stdout):
            return b"", info, ["merge_guard_local_diff_binary_unsupported"]
        # The local diff was reconstructed from the exact reviewed commits.
        # A binary summary omits bytes, so retain their Git blob OIDs as
        # separate evidence; the live head/base SHA must still match GitHub.
        object_delta = _merge_guard_local_git_bytes(
            repo_path,
            ["diff", "--raw", "--abbrev=40", "-z", "--no-ext-diff",
             "--no-textconv", "--no-renames", "--ignore-submodules=none",
             merge_base, head_sha, "--"],
            timeout=60,
        )
        raw_objects = object_delta["stdout_bytes"]
        if (
            object_delta["returncode"] != 0 or not raw_objects
            or len(raw_objects) > 4 * _MERGE_GUARD_MAX_CHANGED_PATH_BYTES
        ):
            return b"", info, ["merge_guard_binary_object_delta_unavailable"]
        info["binary_metadata"] = {
            "kind": "exact-commit-git-blob-oids",
            "base_sha": merge_base,
            "head_sha": head_sha,
            "raw_object_delta_sha256": hashlib.sha256(raw_objects).hexdigest(),
            "raw_object_delta_bytes": len(raw_objects),
        }
    canonical = canonicalize_github_pr_diff_identity(stdout)
    info.update(
        {
            "bytes": len(canonical),
            "sha256": hashlib.sha256(canonical).hexdigest(),
            "canonicalization": "local-bound-git-diff+" + GITHUB_PR_DIFF_IDENTITY_CANONICALIZATION,
        }
    )
    return stdout, info, []


def _merge_guard_legacy_local_review_diff_identity(
    repo_path: Path,
    *,
    base_sha: str,
    head_sha: str,
    expected_sha256: str,
    provider_diff: bytes,
    changed_paths: list[str],
) -> tuple[bool, dict[str, Any]]:
    """Prove that a legacy raw committed Git review diff equals live GitHub hunks.

    Legacy reviewers hash the exact binary no-external-diff committed diff,
    not GitHub's canonical representation. Accept only identical canonical
    hunks and changed paths at the exact bound Git commit pair.
    """
    evidence: dict[str, Any] = {
        "source": "exact-local-committed-review-diff",
        "base_sha": base_sha,
        "head_sha": head_sha,
        "status": "not_proven",
    }
    if (
        not isinstance(provider_diff, bytes)
        or not provider_diff
        or len(provider_diff) > _MERGE_GUARD_MAX_DIFF_BYTES
        or not isinstance(base_sha, str)
        or not isinstance(head_sha, str)
        or not isinstance(expected_sha256, str)
        or _SHA40_RE.fullmatch(base_sha) is None
        or _SHA40_RE.fullmatch(head_sha) is None
        or _SHA256_RE.fullmatch(expected_sha256) is None
        or not changed_paths
        or len(changed_paths) > _MERGE_GUARD_MAX_CHANGED_PATHS
        or _merge_guard_diff_contains_binary_metadata(provider_diff)
    ):
        evidence["reason"] = "invalid_or_unsupported_input"
        return False, evidence

    for label, sha in (("base", base_sha), ("head", head_sha)):
        available, probe = _merge_guard_commit_probe(repo_path, sha)
        evidence[f"{label}_object"] = probe
        if not available:
            evidence["reason"] = f"{label}_commit_object_missing"
            return False, evidence

    try:
        merge_base_result = _merge_guard_local_git_bytes(
            repo_path, ["merge-base", "--all", base_sha, head_sha]
        )
        merge_bases = merge_base_result["stdout_bytes"].splitlines()
        # The review runner uses BASE...HEAD. Do not require BASE itself
        # to be an ancestor: GitHub PR heads normally diverge from main.
        # Multiple merge bases are ambiguous; fail closed rather than
        # guessing which tree to compare with the exact reviewed patch.
        if merge_base_result["returncode"] != 0 or len(merge_bases) != 1:
            evidence["reason"] = "unique_merge_base_unavailable"
            return False, evidence
        try:
            common_ancestor = merge_bases[0].decode("ascii")
        except UnicodeDecodeError:
            evidence["reason"] = "unique_merge_base_invalid"
            return False, evidence
        if _SHA40_RE.fullmatch(common_ancestor) is None:
            evidence["reason"] = "unique_merge_base_invalid"
            return False, evidence
        evidence["common_ancestor_sha"] = common_ancestor
        evidence["base_is_ancestor"] = common_ancestor == base_sha

        local_paths, path_receipt, path_errors = _merge_guard_local_changed_paths(
            repo_path, base_sha=common_ancestor, head_sha=head_sha
        )
        evidence["local_paths"] = path_receipt
        evidence["changed_paths_match"] = not path_errors and local_paths == changed_paths
        if not evidence["changed_paths_match"]:
            evidence["reason"] = "changed_paths_mismatch"
            return False, evidence

        local_result = _merge_guard_local_git_bytes(
            repo_path,
            # Historic review receipts hash the default 3-context Git diff.
            # Pin it explicitly: repository diff.context must not change the proof.
            # Keep the original default Git review-byte format despite later
            # local config changes. Full-index would invalidate signed receipts.
            [
                "-c", "diff.noprefix=false", "-c", "core.abbrev=auto",
                "diff", "--binary", "--no-ext-diff", "--no-textconv",
                "--no-color", "--unified=3", f"{base_sha}...{head_sha}",
            ],
            timeout=60,
        )
        local_diff = local_result["stdout_bytes"]
        if (
            local_result["returncode"] != 0
            or not local_diff
            or len(local_diff) > _MERGE_GUARD_MAX_DIFF_BYTES
            or _merge_guard_diff_contains_binary_metadata(local_diff)
        ):
            evidence["reason"] = "local_diff_unavailable_or_unsupported"
            return False, evidence

        local_digest = hashlib.sha256(local_diff).hexdigest()
        local_canonical_digest = github_pr_diff_identity_sha256(local_diff)
        provider_canonical_digest = github_pr_diff_identity_sha256(provider_diff)
        # First-party reviews sign full-index BASE..HEAD committed bytes.
        # GitHub abbreviates index OIDs. Accept this second representation
        # only when the exact source commits, changed paths and provider
        # hunks have already been proven identical.
        if local_digest != expected_sha256 and local_canonical_digest == provider_canonical_digest:
            full_result = _merge_guard_local_git_bytes(
                repo_path,
                [
                    "-c", "diff.noprefix=false", "-c", "core.abbrev=auto",
                    "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
                    "--ignore-submodules=none", "--unified=3", "--full-index",
                    base_sha, head_sha, "--",
                ],
                timeout=60,
            )
            full_diff = full_result["stdout_bytes"]
            if (
                full_result["returncode"] == 0
                and 0 < len(full_diff) <= _MERGE_GUARD_MAX_DIFF_BYTES
                and not _merge_guard_diff_contains_binary_metadata(full_diff)
                and hashlib.sha256(full_diff).hexdigest() == expected_sha256
                and github_pr_diff_identity_sha256(full_diff) == provider_canonical_digest
            ):
                local_diff = full_diff
                local_digest = expected_sha256
                local_canonical_digest = provider_canonical_digest
                evidence["proof_format"] = "first-party-full-index"
        evidence.update({
            "local_raw_sha256": local_digest,
            "local_canonical_sha256": local_canonical_digest,
            "provider_canonical_sha256": provider_canonical_digest,
            "local_diff_bytes": len(local_diff),
            "raw_digest_matches_review": local_digest == expected_sha256,
            "canonical_hunks_match": local_canonical_digest == provider_canonical_digest,
        })
        if local_canonical_digest != provider_canonical_digest:
            evidence["reason"] = "canonical_hunks_mismatch"
            return False, evidence
        if local_digest != expected_sha256:
            # Authenticated first-party reviews sign the exact NUL-delimited
            # committed --raw Git object delta, not GitHub's textual patch.
            # Never accept that BASE..HEAD metadata on a diverged base:
            # GitHub's PR patch is merge-base...HEAD, a different scope.
            if common_ancestor != base_sha:
                evidence["reason"] = "source_raw_review_requires_base_ancestor"
                return False, evidence
            raw_result = _merge_guard_local_git_bytes(
                repo_path,
                [
                    "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                    "--ignore-submodules=none", "--raw", "--abbrev=40", "-z",
                    base_sha, head_sha, "--",
                ], timeout=60,
            )
            source_raw = raw_result["stdout_bytes"]
            if (
                raw_result["returncode"] != 0
                or not source_raw
                or len(source_raw) > _MERGE_GUARD_MAX_DIFF_BYTES
            ):
                evidence["reason"] = "source_raw_review_unavailable"
                return False, evidence
            source_sha256 = hashlib.sha256(source_raw).hexdigest()
            evidence["source_raw_metadata_sha256"] = source_sha256
            evidence["source_raw_metadata_matches_review"] = (
                source_sha256 == expected_sha256
            )
            if source_sha256 != expected_sha256:
                evidence["reason"] = "review_digest_or_canonical_hunks_mismatch"
                return False, evidence
            evidence["review_identity_kind"] = "first-party-raw-git-metadata"
            evidence["raw_digest_matches_review"] = True
        else:
            evidence["review_identity_kind"] = "legacy-local-text"
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
        evidence["reason"] = f"local_evidence_unavailable:{type(exc).__name__}"
        return False, evidence
    evidence["status"] = "proven"
    return True, evidence



def _merge_guard_first_party_full_index_fallback_equivalence(
    repo_path: Path, *, base_sha: str, head_sha: str,
    expected_sha256: str, fallback_diff: bytes,
    fallback_receipt: dict[str, Any] | None,
) -> tuple[bool, dict[str, Any]]:
    """Prove a signed full-index diff equals a HEAD-attribute-pinned 406 fallback.

    GitHub refuses PR patches above its file/line limits. The already verified
    fallback compares one exact merge-base/head object pair and pins attributes
    to HEAD. To admit a separately signed first-party review of that same pair,
    read its exact full-index bytes and compare the *canonical hunks* to the
    pinned fallback. Neither the expected digest nor a matching title alone
    grants authority. Diverged bases, unsupported binary patches, and drift
    fail closed.
    """
    evidence: dict[str, Any] = {
        "source": "first-party-full-index-versus-pinned-local-pr-diff",
        "base_sha": base_sha,
        "head_sha": head_sha,
        "status": "not_proven",
    }
    if (
        _SHA40_RE.fullmatch(base_sha) is None
        or _SHA40_RE.fullmatch(head_sha) is None
        or _SHA256_RE.fullmatch(expected_sha256) is None
        or not isinstance(fallback_diff, bytes)
        or not fallback_diff
        or len(fallback_diff) > _MERGE_GUARD_MAX_DIFF_BYTES
        or _merge_guard_diff_contains_binary_metadata(fallback_diff)
        or not isinstance(fallback_receipt, dict)
        or fallback_receipt.get("source") != "local-bound-git-diff"
        or fallback_receipt.get("merge_base_sha") != base_sha
        or fallback_receipt.get("returncode") != 0
        or fallback_receipt.get("raw_sha256") != hashlib.sha256(fallback_diff).hexdigest()
    ):
        evidence["reason"] = "unbound_or_unsupported_fallback"
        return False, evidence
    try:
        result = _merge_guard_local_git_bytes(
            repo_path,
            [
                "-c", "diff.noprefix=false", "-c", "color.ui=never",
                "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                "--ignore-submodules=none", "--no-color", "--unified=3",
                "--full-index", base_sha, head_sha, "--",
            ],
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        evidence["reason"] = f"full_index_read_unavailable:{type(exc).__name__}"
        return False, evidence
    original = result.get("stdout_bytes")
    if (
        result.get("returncode") != 0
        or not isinstance(original, bytes)
        or not original
        or len(original) > _MERGE_GUARD_MAX_DIFF_BYTES
        or _merge_guard_diff_contains_binary_metadata(original)
    ):
        evidence["reason"] = "full_index_unavailable_or_unsupported"
        return False, evidence
    signed_sha256 = hashlib.sha256(original).hexdigest()
    full_canonical = github_pr_diff_identity_sha256(original)
    fallback_canonical = github_pr_diff_identity_sha256(fallback_diff)
    evidence.update({
        "full_index_bytes": len(original),
        "full_index_sha256": signed_sha256,
        "full_index_matches_signed_review": signed_sha256 == expected_sha256,
        "full_index_canonical_sha256": full_canonical,
        "pinned_fallback_canonical_sha256": fallback_canonical,
        "canonical_hunks_match": full_canonical == fallback_canonical,
    })
    if signed_sha256 != expected_sha256:
        evidence["reason"] = "signed_full_index_digest_mismatch"
        return False, evidence
    if full_canonical != fallback_canonical:
        evidence["reason"] = "canonical_hunks_mismatch"
        return False, evidence
    evidence["status"] = "proven"
    evidence["proof_format"] = "signed-first-party-full-index-after-github-http406"
    return True, evidence


def _merge_guard_github_diff_too_large(
    info: dict[str, Any], *, changed_files: int
) -> bool:
    if type(changed_files) is not int or changed_files < 0 or info.get("returncode") == 0:
        return False
    message = f"{info.get('stderr', '')}\n{info.get('stdout', '')}"
    if "HTTP 406" not in message or any(
        marker in message for marker in ("HTTP 401", "HTTP 403", "HTTP 429")
    ):
        return False
    # REST gh CLI 20k-line errors omit GraphQL's PullRequest.diff marker.
    # Accept only the exact HTTP 406 line-limit diagnostic, not generic 406s.
    line_limit = re.search(
        r"HTTP 406: (?:Sorry, )?the diff exceeded the maximum number of lines \(20000\)",
        message,
    ) is not None
    file_limit = changed_files > _MERGE_GUARD_GITHUB_DIFF_MAX_FILES and (
        "PullRequest.diff too_large" in message
        or "diff exceeded the maximum number of files" in message
    )
    return line_limit or file_limit


def _merge_guard_exact_large_pr_paths(
    repo_path: Path, *,
    changed_files: int, view_files: Any, base_branch: str, pr_number: int,
    base_sha: str, head_sha: str,
) -> tuple[list[str], dict[str, Any], list[str]]:
    """Prove a >3,000-file PR without trusting GitHub's truncated file listing.

    The PR head/base SHA are checked against the live GitHub view by the caller.
    Git objects must be present at those exact SHAs, and the unique merge-base
    path set must have the provider's exact changedFiles count. The complete
    authenticated diff is checked separately; the first provider file page is
    only an additional disagreement detector, never the source of authority.
    """
    receipt: dict[str, Any] = {
        "source": "exact-head-local-paths-after-github-files-api-cap",
        "changed_files": changed_files,
        "github_files_api_limit": _MERGE_GUARD_GITHUB_PR_FILES_API_LIMIT,
        "base_sha": base_sha,
        "head_sha": head_sha,
    }
    if (
        type(changed_files) is not int
        or not _MERGE_GUARD_GITHUB_PR_FILES_API_LIMIT < changed_files <= _MERGE_GUARD_MAX_CHANGED_PATHS
    ):
        return [], receipt, ["merge_guard_large_pr_count_out_of_bounds"]
    objects, object_errors = _merge_guard_ensure_pr_objects(
        repo_path, base_branch=base_branch, pr_number=pr_number,
        base_sha=base_sha, head_sha=head_sha,
    )
    receipt["git_objects"] = objects
    if object_errors:
        return [], receipt, object_errors
    try:
        records, merge_base = bound_local_pr_file_records(
            repo_path, base=base_sha, head=head_sha,
        )
    except (OSError, BoundLocalDiffError, subprocess.SubprocessError) as exc:
        receipt["status"] = "blocked"
        receipt["local_error_class"] = type(exc).__name__
        return [], receipt, ["merge_guard_large_pr_local_file_records_unavailable"]
    paths = [record["path"] for record in records]
    receipt["local_paths"] = {
        "source": "local-bound-git-name-status",
        "merge_base_sha": merge_base,
        "records_sha256": _sha256_json(records),
    }
    receipt["complete_path_count"] = len(paths)
    receipt["complete_paths_sha256"] = _sha256_json(paths)
    errors = [
        "merge_guard_" + error
        for error in large_pr_file_sample_errors(
            records, changed_files=changed_files, sample=view_files,
        )
    ]
    if isinstance(view_files, list):
        receipt["provider_sample_count"] = len(view_files)
        receipt["provider_sample_sha256"] = _sha256_json(view_files)
    if (
        len(_canonical_json(paths).encode("utf-8"))
        > _MERGE_GUARD_MAX_CHANGED_PATH_BYTES
    ):
        errors.append("merge_guard_large_pr_changed_paths_exceed_byte_limit")
    receipt["status"] = "verified" if not errors else "blocked"
    return (paths if not errors else []), receipt, errors


def _merge_guard_github_file_records(
    repo_path: Path,
    github_runner: Any,
    *,
    repo_slug: str,
    pr_number: int,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    args = [
        "api",
        "--paginate",
        f"repos/{repo_slug}/pulls/{pr_number}/files?per_page=100",
        "--jq",
        ".[] | [.filename,.status,(.previous_filename // null)] | @json",
    ]
    try:
        raw = github_runner(repo_path, args)
    except Exception as exc:
        return [], {"command": ["gh", *args], "error_class": type(exc).__name__}, [
            f"merge_guard_live_files_exception:{type(exc).__name__}"
        ]
    info = _merge_guard_result_info(raw)
    receipt = {
        "command": ["gh", *args],
        "returncode": info["returncode"],
        "stdout_sha256": hashlib.sha256(info["stdout"].encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(info["stderr"].encode()).hexdigest(),
    }
    if info["returncode"] != 0:
        return [], receipt, ["merge_guard_live_files_failed"]
    records: list[dict[str, Any]] = []
    status_map = {
        "added": "ADDED",
        "modified": "MODIFIED",
        "removed": "DELETED",
        "renamed": "RENAMED",
        "copied": "COPIED",
    }
    for index, line in enumerate(info["stdout"].splitlines()):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            return [], receipt, [f"merge_guard_live_files_invalid_json:{index}"]
        if not isinstance(item, list) or len(item) != 3:
            return [], receipt, [f"merge_guard_live_files_invalid_record:{index}"]
        path, status, previous_path = item
        mapped_status = status_map.get(status) if isinstance(status, str) else None
        record: dict[str, Any] = {"path": path, "changeType": mapped_status}
        if previous_path is not None:
            record["previousPath"] = previous_path
        records.append(record)
        if len(records) > _MERGE_GUARD_MAX_CHANGED_PATHS:
            return [], receipt, ["merge_guard_live_files_exceed_entry_limit"]
    receipt["record_count"] = len(records)
    receipt["records_sha256"] = _sha256_json(records)
    return records, receipt, []


def _merge_guard_result_info(result: Any) -> dict[str, Any]:
    if not isinstance(result, dict):
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": "runner returned non-object",
            "stdout_bytes": None,
            "stderr_bytes": None,
        }
    stdout = result.get("stdout", "")
    stderr = result.get("stderr", "")
    if isinstance(stdout, bytes):
        stdout_text = stdout.decode("utf-8", errors="replace")
        stdout_bytes: bytes | None = stdout
    else:
        stdout_text = str(stdout)
        raw_stdout = result.get("stdout_bytes")
        stdout_bytes = raw_stdout if isinstance(raw_stdout, bytes) else None
    if isinstance(stderr, bytes):
        stderr_text = stderr.decode("utf-8", errors="replace")
        stderr_bytes: bytes | None = stderr
    else:
        stderr_text = str(stderr)
        raw_stderr = result.get("stderr_bytes")
        stderr_bytes = raw_stderr if isinstance(raw_stderr, bytes) else None
    return {
        "returncode": int(result.get("returncode", 1)),
        "stdout": stdout_text,
        "stderr": stderr_text,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
    }


class CaptainMergeQueueObservedUnderGuard(RuntimeError):
    def __init__(
        self,
        *,
        entry: dict[str, Any],
        base_update_guard_mode: str | None,
        safely_reconcilable: bool,
    ) -> None:
        super().__init__("merge queue entry observed inside atomic dispatch guard")
        self.entry = dict(entry)
        self.base_update_guard_mode = base_update_guard_mode
        self.safely_reconcilable = safely_reconcilable


def _dispatch_merge_queue_readback(
    repo_path: Path,
    github_runner: Any,
    *,
    repo_slug: str,
    pr_number: int,
    expected_head: str,
    expected_base: str,
    expected_base_sha: str,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    owner, name = repo_slug.split("/", 1)
    query = (
        "query($owner:String!,$name:String!,$number:Int!){"
        "repository(owner:$owner,name:$name){pullRequest(number:$number){"
        "id state headRefOid baseRefName baseRefOid "
        "mergeQueueEntry{id position estimatedTimeToMerge}}}}"
    )
    args = [
        "api",
        "graphql",
        "-f",
        f"query={query}",
        "-F",
        f"owner={owner}",
        "-F",
        f"name={name}",
        "-F",
        f"number={pr_number}",
    ]
    try:
        raw = github_runner(repo_path, args)
    except Exception as exc:  # pragma: no cover - defensive receipt boundary
        raw = {
            "returncode": 1,
            "stdout": "",
            "stderr": f"merge queue dispatch readback exception: {type(exc).__name__}: {exc}",
        }
    info = _merge_guard_result_info(raw)
    evidence: dict[str, Any] = {
        "command": ["gh", *args],
        "returncode": info["returncode"],
        "stdout_sha256": hashlib.sha256(info["stdout"].encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(info["stderr"].encode("utf-8")).hexdigest(),
    }
    if info["returncode"] != 0:
        errors = ["merge_guard_dispatch_queue_readback_unavailable"]
        evidence["errors"] = errors
        return None, evidence, errors
    try:
        payload = json.loads(info["stdout"])
    except json.JSONDecodeError:
        errors = ["merge_guard_dispatch_queue_readback_invalid_json"]
        evidence["errors"] = errors
        return None, evidence, errors
    if not isinstance(payload, dict):
        errors = ["merge_guard_dispatch_queue_readback_not_object"]
        evidence["errors"] = errors
        return None, evidence, errors
    if "errors" in payload:
        errors = ["merge_guard_dispatch_queue_readback_graphql_errors"]
        evidence["errors"] = errors
        return None, evidence, errors
    repository = payload.get("data", {}).get("repository") if isinstance(payload.get("data"), dict) else None
    viewed = repository.get("pullRequest") if isinstance(repository, dict) else None
    if not isinstance(viewed, dict):
        errors = ["merge_guard_dispatch_queue_readback_invalid"]
        evidence["errors"] = errors
        return None, evidence, errors
    errors: list[str] = []
    if viewed.get("state") != "OPEN":
        errors.append("merge_guard_dispatch_queue_pr_state_not_open")
    if viewed.get("headRefOid") != expected_head:
        errors.append("merge_guard_dispatch_queue_head_mismatch")
    if viewed.get("baseRefName") != expected_base:
        errors.append("merge_guard_dispatch_queue_base_mismatch")
    if viewed.get("baseRefOid") != expected_base_sha:
        errors.append("merge_guard_dispatch_queue_base_sha_mismatch")
    evidence["view_binding_sha256"] = _sha256_json(
        {
            "state": viewed.get("state"),
            "headRefOid": viewed.get("headRefOid"),
            "baseRefName": viewed.get("baseRefName"),
            "baseRefOid": viewed.get("baseRefOid"),
        }
    )
    # Node identity comes from the same exact PR/head/base observation.
    evidence["pull_request_node_id"] = viewed.get("id")
    entry = viewed.get("mergeQueueEntry")
    if entry is None:
        evidence["entry_present"] = False
        evidence["errors"] = list(errors)
        return None, evidence, errors
    if not isinstance(entry, dict):
        errors.append("merge_guard_dispatch_queue_entry_invalid")
        evidence["entry_present"] = True
        evidence["errors"] = list(errors)
        return None, evidence, errors
    entry_id = entry.get("id")
    position = entry.get("position")
    estimated = entry.get("estimatedTimeToMerge")
    if (
        not isinstance(entry_id, str)
        or not entry_id.strip()
        or isinstance(position, bool)
        or not isinstance(position, int)
        or position < 1
        or (
            estimated is not None
            and (isinstance(estimated, bool) or not isinstance(estimated, int) or estimated < 0)
        )
    ):
        errors.append("merge_guard_dispatch_queue_entry_invalid")
        evidence["entry_present"] = True
        evidence["errors"] = list(errors)
        return None, evidence, errors
    normalized: dict[str, Any] = {"id": entry_id, "position": position}
    if estimated is not None:
        normalized["estimated_time_to_merge"] = estimated
    evidence["entry_present"] = True
    evidence["entry_sha256"] = _sha256_json(normalized)
    evidence["errors"] = list(errors)
    return normalized, evidence, errors


def _github_rules_plan_limit_error(stderr: str) -> bool:
    normalized = " ".join(str(stderr).casefold().split())
    return (
        "http 403" in normalized
        and "upgrade to github pro" in normalized
        and "make this repository public" in normalized
    )


def _merge_guard_git_command(repo_path: Path, args: list[str], *, timeout: int = 60) -> dict[str, Any]:
    completed = subprocess.run(
        [grabowski_git_ssh.trusted_git_cli_path(), "-C", str(repo_path), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=timeout,
        env={
            "HOME": str(Path.home()),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        },
    )
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def _exact_base_git_cas_pr_scope_error(bindings: dict[str, Any]) -> str | None:
    if bindings.get("is_cross_repository") is False:
        return None
    return "merge_guard_plan_fallback_requires_same_repository_pr"


def _exact_base_git_cas_effect_scope_errors(action: dict[str, Any]) -> list[str]:
    scope = action.get("scope")
    if not isinstance(scope, dict):
        return ["merge_guard_plan_fallback_scope_missing"]
    allowed = {
        str(item).strip().casefold()
        for item in scope.get("allowed_effects", [])
        if isinstance(item, str) and item.strip()
    }
    forbidden = {
        str(item).strip().casefold()
        for item in scope.get("forbidden_effects", [])
        if isinstance(item, str) and item.strip()
    }
    errors: list[str] = []
    if "branch-deletion" in forbidden:
        errors.append("merge_guard_plan_fallback_branch_deletion_forbidden")
    elif "branch-deletion" not in allowed:
        errors.append("merge_guard_plan_fallback_branch_deletion_scope_missing")
    return errors


def _exact_base_git_cas_commit_identity(
    repo_path: Path,
    github_runner: Any,
) -> tuple[dict[str, str] | None, dict[str, Any], list[str]]:
    value, query, query_errors = _github_json_call(
        repo_path,
        github_runner,
        ["api", "user"],
        label="exact_base_git_cas_authenticated_user",
    )
    evidence: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_exact_base_git_cas_commit_identity",
        "source": "github_authenticated_user_api",
        "query": query,
        "status": "unavailable" if query_errors else "invalid",
        "noreply_format": None,
        "identity_sha256": None,
        "errors": [],
    }
    if query_errors:
        errors = ["exact_base_git_cas_authenticated_user_query_failed"]
        evidence["errors"] = errors
        return None, evidence, errors
    if not isinstance(value, dict):
        errors = ["exact_base_git_cas_authenticated_user_payload_invalid"]
        evidence["errors"] = errors
        return None, evidence, errors

    login = value.get("login")
    account_id = value.get("id")
    account_type = value.get("type")
    created_at = _github_datetime(value.get("created_at"))
    if (
        not isinstance(login, str)
        or _GITHUB_LOGIN_RE.fullmatch(login) is None
        or type(account_id) is not int
        or account_id <= 0
        or account_type != "User"
        or created_at is None
    ):
        errors = ["exact_base_git_cas_authenticated_user_identity_invalid"]
        evidence["errors"] = errors
        return None, evidence, errors
    if created_at < _GITHUB_ID_NOREPLY_CUTOFF:
        errors = ["exact_base_git_cas_authenticated_user_noreply_unproven"]
        evidence["errors"] = errors
        return None, evidence, errors

    email = f"{account_id}+{login}@users.noreply.github.com"
    identity_material = {
        "account_id": account_id,
        "login": login,
        "email": email,
    }
    evidence.update(
        {
            "status": "resolved",
            "account_type": "User",
            "noreply_format": "id_plus_login",
            "identity_sha256": _sha256_json(identity_material),
            "errors": [],
        }
    )
    return {"name": login, "email": email}, evidence, []


_PR_HEAD_CAS_GITHUB_SSH_RE = re.compile(
    r"(?:(?P<scp_user>git|org-[1-9][0-9]{0,15})@github\.com:"
    r"(?P<scp_path>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?)"
    r"|ssh://(?P<uri_user>git|org-[1-9][0-9]{0,15})@github\.com/"
    r"(?P<uri_path>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?))\Z"
)


def _pr_head_cas_github_ssh_login(value: str, repo_slug: str) -> str | None:
    """Allow GitHub's canonical Git user or a bounded organization SSH login.

    Both URL forms pin the literal github.com host and canonical repository path.
    An org-scoped SSH login is transport identity only, never review or merge
    authority: the exact authenticated remote refs and GitHub PR still control CAS.
    """
    if not isinstance(value, str):
        return None
    match = _PR_HEAD_CAS_GITHUB_SSH_RE.fullmatch(value)
    if match is None:
        return None
    try:
        repository = _merge_guard_github_repository_identity(value)
    except RuntimeError:
        return None
    if repository.casefold() != repo_slug.casefold():
        return None
    return match.group("scp_user") or match.group("uri_user")


def _pr_head_conflict_path(value: Any) -> str:
    """Restrict the first repair cohort to ordinary UTF-8 repository paths."""
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 1024
        or value.startswith("/")
        or "\\" in value
        or "\ufffd" in value
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        or any(part in {"", ".", ".."} or part.casefold() == ".git"
               for part in value.split("/"))
    ):
        raise RuntimeError("invalid PR-head conflict path")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise RuntimeError("invalid UTF-8 PR-head conflict path") from exc
    return value


def _validate_pr_head_conflict_resolution(value: Any) -> dict[str, Any] | None:
    """Bind the explicit resolution to exact stage blobs, not path patterns."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - {"mode", "paths", "expected_tree"}:
        raise RuntimeError("invalid PR-head conflict resolution envelope")
    mode = value.get("mode")
    if mode not in ("preview", "apply"):
        raise RuntimeError("invalid PR-head conflict resolution mode")
    raw_paths = value.get("paths", [])
    if not isinstance(raw_paths, list) or len(raw_paths) > 1024:
        raise RuntimeError("invalid PR-head conflict resolution paths")
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in raw_paths:
        if not isinstance(entry, dict) or set(entry) != {
            "path", "base_blob", "head_blob", "incoming_blob"
        }:
            raise RuntimeError("invalid PR-head conflict stage binding")
        path = _pr_head_conflict_path(entry["path"])
        if path in seen:
            raise RuntimeError("duplicate PR-head conflict path")
        seen.add(path)
        for key in ("base_blob", "head_blob", "incoming_blob"):
            if not isinstance(entry[key], str) or _SHA40_RE.fullmatch(entry[key]) is None:
                raise RuntimeError("invalid PR-head conflict stage blob")
        entries.append(dict(entry))
    expected_tree = value.get("expected_tree")
    if mode == "apply":
        if not entries or not isinstance(expected_tree, str) or _SHA40_RE.fullmatch(expected_tree) is None:
            raise RuntimeError("PR-head conflict apply requires all paths and exact preview tree")
    elif "expected_tree" in value:
        raise RuntimeError("PR-head conflict preview must not provide expected_tree")
    return {"mode": mode, "paths": sorted(entries, key=lambda item: item["path"]),
            "expected_tree": expected_tree}


def _pr_head_conflict_inventory(stdout: str) -> list[dict[str, str]]:
    """Read Git's exact NUL-delimited three-stage regular-file index entries."""
    if not stdout or not stdout.endswith("\0"):
        raise RuntimeError("PR-head conflict inventory is empty or incomplete")
    stages: dict[str, dict[str, str]] = {}
    for record in stdout[:-1].split("\0"):
        header, separator, path = record.partition("\t")
        fields = header.split(" ")
        if (
            not separator
            or len(fields) != 3
            or fields[0] != "100644"
            or _SHA40_RE.fullmatch(fields[1]) is None
            or fields[2] not in {"1", "2", "3"}
        ):
            raise RuntimeError("unsupported PR-head conflict stage or file mode")
        path = _pr_head_conflict_path(path)
        entry = stages.setdefault(path, {})
        if fields[2] in entry:
            raise RuntimeError("duplicate PR-head conflict stage")
        entry[fields[2]] = fields[1]
    if len(stages) > 1024:
        raise RuntimeError("PR-head conflict inventory exceeds repair bound")
    inventory = []
    for path, entry in sorted(stages.items()):
        if set(entry) != {"1", "2", "3"}:
            raise RuntimeError("PR-head conflict requires three regular-file stages")
        inventory.append({"path": path, "base_blob": entry["1"],
                          "head_blob": entry["2"], "incoming_blob": entry["3"]})
    return inventory


def _prepare_pr_head_conflict_tree(
    run: Any, root: Path, plan: dict[str, Any], *,
    head_sha: str, base_sha: str, merge_returncode: int,
) -> tuple[list[dict[str, str]], str | None]:
    """Resolve only enumerated conflicts to the already prepared head blobs.

    Clean auto-merged index entries remain untouched. No caller path is read
    from the filesystem and no arbitrary replacement tree is accepted.
    """
    if merge_returncode != 1:
        raise RuntimeError("PR-head conflict repair requires an actual failed merge")
    for stage, ref, expected in (
        ("verify-conflict-head", "HEAD", head_sha),
        ("verify-conflict-merge-head", "MERGE_HEAD", base_sha),
    ):
        info = run(stage, root, ["rev-parse", "--verify", ref])
        if info["returncode"] != 0 or info["stdout"].strip() != expected:
            raise RuntimeError("PR-head conflict parent binding failed")
    info = run("read-conflict-stages", root, ["ls-files", "--unmerged", "-z"])
    if info["returncode"] != 0:
        raise RuntimeError("PR-head conflict inventory read failed")
    inventory = _pr_head_conflict_inventory(info["stdout"])
    ancestor = run(
        "verify-conflict-merge-base", root,
        ["merge-base", "--all", head_sha, base_sha],
    )
    merge_bases = ancestor["stdout"].splitlines()
    if (ancestor["returncode"] != 0 or len(merge_bases) != 1
            or _SHA40_RE.fullmatch(merge_bases[0]) is None):
        raise RuntimeError("PR-head conflict requires a unique actual merge base")
    # Rename and directory/file conflicts can have valid-looking stage triples
    # at a path different from the original tree entry. This cohort supports
    # ordinary same-path content conflicts only; never silently take a moved
    # blob as a prepared resolution.
    for item in inventory:
        for revision, blob in ((merge_bases[0], item["base_blob"]),
                               (head_sha, item["head_blob"]),
                               (base_sha, item["incoming_blob"])):
            observed = run(
                "verify-conflict-same-path-tree-entry", root,
                ["--literal-pathspecs", "ls-tree", "-z", revision, "--",
                 item["path"]],
            )
            expected = f"100644 blob {blob}\t{item['path']}\0"
            if observed["returncode"] != 0 or observed["stdout"] != expected:
                raise RuntimeError("PR-head conflict is not an ordinary same-path file conflict")
    if not plan["paths"]:
        return inventory, None
    if inventory != plan["paths"]:
        raise RuntimeError("PR-head conflict resolution does not exactly match all live stages")
    for item in inventory:
        resolved = run(
            "resolve-conflict-index-entry", root,
            ["update-index", "--add", "--cacheinfo",
             f"100644,{item['head_blob']},{item['path']}"],
        )
        if resolved["returncode"] != 0:
            raise RuntimeError("PR-head conflict index resolution failed")
    remaining = run("verify-conflicts-cleared", root, ["ls-files", "--unmerged", "-z"])
    if remaining["returncode"] != 0 or remaining["stdout"]:
        raise RuntimeError("PR-head conflict index is not fully resolved")
    written = run("write-resolved-conflict-tree", root, ["write-tree"])
    tree = written["stdout"].strip()
    if written["returncode"] != 0 or _SHA40_RE.fullmatch(tree) is None:
        raise RuntimeError("PR-head conflict resolved tree unavailable")
    if plan["mode"] == "apply" and tree != plan["expected_tree"]:
        raise RuntimeError("PR-head conflict resolved tree differs from preview")
    return inventory, tree


_PR_HEAD_CONFLICT_REVIEW_PATCH_MAX_BYTES = 1024 * 1024


def _pr_head_conflict_review_patch(
    run: Any, root: Path, head_sha: str, resolved_tree: str,
) -> dict[str, Any]:
    """Export a complete, replayable exact-tree diff before temp cleanup.

    Use a private server-created output file outside the disposable checkout:
    the normal text runner strips newlines, so its stdout is not a byte-exact
    transport for a Git patch. No caller path or repository-controlled output
    destination is used. Oversize or non-UTF-8 patches fail closed.
    """
    with tempfile.TemporaryDirectory(prefix="grabowski-conflict-review-") as directory:
        patch_path = Path(directory) / "resolved.patch"
        info = run(
            "export-conflict-review-patch", root,
            ["diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
             "--no-renames", "--no-color", "--src-prefix=a/", "--dst-prefix=b/",
             f"--output={patch_path}", head_sha, resolved_tree, "--"],
        )
        if info["returncode"] != 0:
            raise RuntimeError("PR-head conflict review patch export failed")
        try:
            with patch_path.open("rb") as stream:
                raw = stream.read(_PR_HEAD_CONFLICT_REVIEW_PATCH_MAX_BYTES + 1)
        except OSError as exc:
            raise RuntimeError("PR-head conflict review patch unavailable") from exc
    if len(raw) > _PR_HEAD_CONFLICT_REVIEW_PATCH_MAX_BYTES:
        raise RuntimeError("PR-head conflict review patch exceeds export bound")
    try:
        patch_text = raw.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise RuntimeError("PR-head conflict review patch is not UTF-8") from exc
    return {
        "from_head": head_sha,
        "resolved_tree": resolved_tree,
        "format": "git-diff-binary-full-index-v1",
        "encoding": "utf-8",
        "byte_count": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "patch": patch_text,
    }


def _import_published_head_object(
    repo_path: Path, *, remote_url: str, merge_sha: str,
    parent_fields: list[str], merge_tree_sha: str, run: Any,
    required_base_sha: str | None = None,
) -> dict[str, Any]:
    """Import exact proven objects without moving refs or shallow boundaries."""
    local_import: dict[str, Any] = {
        "status": "failed",
        "head_sha": merge_sha,
        "reason": "not_verified",
    }
    try:
        shallow = run(
            "local-import-shallow-check",
            repo_path,
            ["rev-parse", "--is-shallow-repository"],
        )
        shallow_state = shallow["stdout"].strip()
        if shallow["returncode"] != 0 or shallow_state not in {"false", "true"}:
            local_import["reason"] = "unknown_shallow_state"
        else:
            # Object availability is not a full-ancestry assertion.
            # A ref-free fetch from a full remote can populate a shallow
            # checkout without moving its existing shallow boundary.
            # Never deepen, unshallow or allow Git to update that boundary.
            def shallow_boundary() -> tuple[Path, bytes]:
                observed = run(
                    "read-local-import-shallow-path", repo_path,
                    ["rev-parse", "--path-format=absolute", "--git-path", "shallow"],
                )
                path = Path(observed["stdout"].strip())
                if (
                    observed["returncode"] != 0
                    or not path.is_absolute()
                    or path.is_symlink()
                    or not path.is_file()
                ):
                    raise RuntimeError("shallow boundary unavailable")
                with path.open("rb") as stream:
                    content = stream.read(1024 * 1024 + 1)
                if not content or len(content) > 1024 * 1024 or any(
                    _SHA40_RE.fullmatch(line.decode("ascii")) is None
                    for line in content.splitlines()
                ):
                    raise RuntimeError("shallow boundary invalid")
                return path, content

            boundary_before = shallow_boundary() if shallow_state == "true" else None
            # Reuse the existing remote-head-materialize SSH pin
            # primitive; do not invoke its checkout/lane transitions.
            from grabowski_grips import _remote_materialization_pinned_target

            pinned_remote, pin_config = _remote_materialization_pinned_target(
                remote_url
            )
            def object_present(sha: str) -> bool:
                return run(
                    "verify-local-import-object", repo_path,
                    ["--no-replace-objects", "cat-file", "-e", f"{sha}^{{commit}}"],
                )["returncode"] == 0

            def fetch_object(sha: str) -> str | None:
                fetched = run(
                    "import-published-head-object", repo_path,
                    [
                        "-c", pin_config,
                        "-c", "protocol.ext.allow=never",
                        "-c", "fetch.writeCommitGraph=false",
                        "-c", "gc.auto=0",
                        "-c", "maintenance.auto=false",
                        "fetch", "--no-tags", "--no-write-fetch-head",
                        "--no-recurse-submodules", "--no-prune", "--no-prune-tags",
                        "--no-update-shallow", "--refmap=",
                        "--upload-pack=git-upload-pack", pinned_remote, sha,
                    ],
                    timeout=120,
                )
                shallow_after = run(
                    "local-import-shallow-readback", repo_path,
                    ["rev-parse", "--is-shallow-repository"],
                )
                if (
                    shallow_after["returncode"] != 0
                    or shallow_after["stdout"].strip() != shallow_state
                    or (boundary_before is not None and shallow_boundary() != boundary_before)
                ):
                    return "shallow_boundary_unverified"
                return "fetch_failed" if fetched["returncode"] != 0 else None

            # An already-present shallow head can negotiate away all its
            # missing ancestors. Fetch the independently proven base itself
            # if necessary; never move the shallow boundary to expose it.
            error = None
            if required_base_sha is None or not object_present(merge_sha):
                error = fetch_object(merge_sha)
            if error is None and required_base_sha is not None and not object_present(required_base_sha):
                error = fetch_object(required_base_sha)
                if error is None and not object_present(required_base_sha):
                    error = "base_object_unavailable"
            if error is not None:
                local_import["reason"] = error
            else:
                # Read raw commit headers. rev-list suppresses parent edges
                # at the shallow boundary even when those objects exist.
                imported_commit = run(
                    "verify-imported-head-commit",
                    repo_path,
                    ["--no-replace-objects", "cat-file", "commit", merge_sha],
                )
                header, separator, _ = imported_commit["stdout"].partition("\n\n")
                lines = header.splitlines()
                trees = [line[5:] for line in lines if line.startswith("tree ")]
                parents = [line[7:] for line in lines if line.startswith("parent ")]
                if (
                    imported_commit["returncode"] == 0
                    and separator
                    and [merge_sha, *parents] == parent_fields
                    and trees == [merge_tree_sha]
                ):
                    local_import.update(status="verified", reason=None)
                else:
                    local_import["reason"] = "imported_identity_unverified"
    except Exception as exc:
        # A local import exception cannot erase proven remote success
        # or cause callers to repeat the already applied CAS push.
        local_import["reason"] = f"import_exception:{type(exc).__name__}"
    return local_import


_PR_HEAD_CAS_PUSH_FAILURE_PHASE = "exact-head-cas-push"
_PR_HEAD_CAS_PUSH_EXCEPTION_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
# Shared closed vocabularies of the producer; the durable readback in
# grabowski_grips revalidates against these same objects, never a copy.
_PR_HEAD_CAS_PORCELAIN_FLAGS = frozenset({" ", "+", "-", "*", "!", "="})
_PR_HEAD_CAS_TIMEOUT_EXCEPTIONS = frozenset({"TimeoutExpired", "TimeoutError"})
# Closed vocabulary.  Each code is only emitted when its fixed marker was
# observed verbatim in the bounded push response; provider text itself is never
# copied into evidence, only digested.
_PR_HEAD_CAS_PORCELAIN_REJECTIONS = (
    ("[rejected] (stale info)", "lease_stale"),
    ("[rejected] (non-fast-forward)", "non_fast_forward"),
    ("[rejected] (fetch first)", "non_fast_forward"),
    ("[remote rejected]", "remote_rejected"),
    ("[remote failure]", "remote_failure"),
)
_PR_HEAD_CAS_STDERR_MARKERS = (
    ("Permission denied (publickey", "auth_denied"),
    ("Could not resolve hostname", "transport_unreachable"),
    ("Connection timed out", "transport_unreachable"),
    ("Connection refused", "transport_unreachable"),
    ("Connection closed by remote host", "transport_unreachable"),
    ("kex_exchange_identification", "transport_unreachable"),
)
_PR_HEAD_CAS_PUSH_FAILURE_CODES = frozenset(
    {code for _, code in _PR_HEAD_CAS_PORCELAIN_REJECTIONS}
    | {code for _, code in _PR_HEAD_CAS_STDERR_MARKERS}
    | {"push_exception", "push_timeout", "unclassified"}
)
# Causes that are themselves target-specific evidence that this push did not
# update the head ref: a rejected ("!") porcelain line for the target ref with
# a refusal summary.  Post-push readback equality alone can never prove that a
# push was not applied (another actor may have restored the old head after an
# applied push), so every other cause, including "[remote failure]", exceptions,
# timeouts, transport/auth markers and unclassified responses, stays unknown.
_PR_HEAD_CAS_NOT_APPLIED_CODES = frozenset(
    {"lease_stale", "non_fast_forward", "remote_rejected"}
)


def _pr_head_cas_push_failure_projection(
    push: dict[str, Any], *, head_ref: str
) -> dict[str, Any]:
    """Classify one non-applied or unclear CAS push into a bounded code.

    Only fixed markers are matched; anything else stays ``unclassified``.  The
    projection binds the exact response through digests and never states a
    concrete cause that the response itself did not show.
    """

    stdout = push.get("stdout") if isinstance(push.get("stdout"), str) else ""
    stderr = push.get("stderr") if isinstance(push.get("stderr"), str) else ""
    returncode = push.get("returncode")
    projection: dict[str, Any] = {
        "phase": _PR_HEAD_CAS_PUSH_FAILURE_PHASE,
        "code": "unclassified",
        "matched_marker": None,
        "porcelain_ref_flag": None,
        # Whether stdout carried a porcelain line for the target ref at all;
        # kept separately because an unsupported flag is projected as None.
        "porcelain_target_line_present": False,
        "returncode": returncode if type(returncode) is int else None,
        "exception_type": None,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
    }
    exception_type = push.get("exception_type")
    if isinstance(exception_type, str):
        bounded = (
            exception_type
            if _PR_HEAD_CAS_PUSH_EXCEPTION_RE.fullmatch(exception_type)
            else "UnrecognizedException"
        )
        projection["exception_type"] = bounded
        projection["code"] = (
            "push_timeout" if bounded in _PR_HEAD_CAS_TIMEOUT_EXCEPTIONS
            else "push_exception"
        )
        return projection
    ref_line = None
    for line in stdout.splitlines()[:64]:
        fields = line.split("\t")
        if len(fields) >= 3 and fields[1].endswith(f":{head_ref}"):
            ref_line = fields
            break
    if ref_line is not None:
        flag = ref_line[0]
        projection["porcelain_target_line_present"] = True
        projection["porcelain_ref_flag"] = (
            flag if flag in _PR_HEAD_CAS_PORCELAIN_FLAGS else None
        )
        # A rejection summary is only a cause on a rejected ("!") target line.
        if flag == "!":
            summary = ref_line[2][:200]
            for marker, code in _PR_HEAD_CAS_PORCELAIN_REJECTIONS:
                if summary.startswith(marker):
                    projection["code"] = code
                    projection["matched_marker"] = marker
                    return projection
    else:
        # Transport/auth stderr markers only explain a push that produced no
        # porcelain line for the target ref at all.
        for marker, code in _PR_HEAD_CAS_STDERR_MARKERS:
            if marker in stderr[:8192]:
                projection["code"] = code
                projection["matched_marker"] = marker
                return projection
    if returncode == 124:
        projection["code"] = "push_timeout"
    return projection


def _exact_base_content_git_head_cas_update_pr_head(
    repo_path: Path,
    *,
    base_branch: str,
    base_sha: str,
    head_sha: str,
    head_branch: str,
    pr_number: int,
    github_runner: Any,
    git_runner: Any = _merge_guard_git_command,
    on_dispatch: Any | None = None,
    conflict_resolution: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Merge one exact base commit into one exact PR head and CAS-publish that head.

    The merge commit is constructed only from the caller-bound base/head commits,
    so a later base advance can never be substituted into the published content.
    The existing head branch is updated with an exact old-head force-with-lease.
    Base is read immediately before and after publication; a concurrent base advance
    therefore yields a known stale-base convergence that callers must renew, not an
    unbound merge.  Any non-successful or exceptional push response is reconciled
    through authoritative remote-ref readback before retry safety is classified.
    """

    conflict_plan = _validate_pr_head_conflict_resolution(conflict_resolution)
    if _SHA40_RE.fullmatch(base_sha) is None or _SHA40_RE.fullmatch(head_sha) is None:
        raise RuntimeError("exact PR-head convergence requires canonical commit SHAs")
    if type(pr_number) is not int or pr_number <= 0:
        raise RuntimeError("exact PR-head convergence pull request number is invalid")
    if not isinstance(base_branch, str) or not base_branch.strip():
        raise RuntimeError("exact PR-head convergence base branch is invalid")
    if not isinstance(head_branch, str) or not head_branch.strip():
        raise RuntimeError("exact PR-head convergence head branch is invalid")
    if head_branch == base_branch:
        raise RuntimeError(
            "exact PR-head convergence requires distinct base and head branches"
        )

    base_ref = f"refs/heads/{base_branch}"
    head_ref = f"refs/heads/{head_branch}"
    pull_ref = f"refs/pull/{pr_number}/head"
    for candidate_ref, label in ((base_ref, "base"), (head_ref, "head")):
        ref_check = _merge_guard_result_info(
            git_runner(repo_path, ["check-ref-format", candidate_ref])
        )
        if ref_check["returncode"] != 0:
            raise RuntimeError(f"exact PR-head convergence {label} ref is invalid")

    remote = _merge_guard_result_info(
        git_runner(repo_path, ["remote", "get-url", "origin"])
    )
    if remote["returncode"] != 0 or not remote["stdout"].strip():
        raise RuntimeError("exact PR-head convergence cannot resolve origin")
    remote_url = remote["stdout"].strip()
    try:
        repo_slug = _merge_guard_github_repository_identity(remote_url)
    except RuntimeError as exc:
        raise RuntimeError(
            "exact PR-head convergence origin is not canonical GitHub"
        ) from exc
    origin_login = _pr_head_cas_github_ssh_login(remote_url, repo_slug)
    if origin_login is None:
        raise RuntimeError(
            "exact PR-head convergence requires canonical SSH GitHub origin"
        )

    evidence: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_exact_base_content_git_head_cas_pr_head_update",
        "repository": repo_slug,
        "base_branch": base_branch,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "head_branch": head_branch,
        "pull_request": pr_number,
        "remote_sha256": hashlib.sha256(remote_url.encode("utf-8")).hexdigest(),
        "protected_base_mutation": False,
        "base_content_bound": True,
        "base_live_ref_cas_bound": False,
        "head_branch_delete": False,
        "head_update_mode": "force_with_exact_old_lease",
        "head_ref_cas_bound": True,
        "explicit_effects": ["head-branch-update"],
        "stages": [],
    }
    commit_identity, identity_evidence, identity_errors = (
        _exact_base_git_cas_commit_identity(repo_path, github_runner)
    )
    evidence["commit_identity"] = identity_evidence
    if identity_errors or commit_identity is None:
        raise RuntimeError(
            "exact PR-head convergence cannot resolve provider-compatible GitHub commit identity"
        )

    def run(
        stage: str, root: Path, args: list[str], *, timeout: int = 60
    ) -> dict[str, Any]:
        try:
            raw = git_runner(root, args, timeout=timeout)
        except Exception as exc:  # outcome ambiguity must survive as evidence
            evidence["stages"].append(
                {
                    "stage": stage,
                    "returncode": None,
                    "exception_type": type(exc).__name__,
                    "stdout_sha256": hashlib.sha256(b"").hexdigest(),
                    "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                }
            )
            return {
                "returncode": 125,
                "stdout": "",
                "stderr": "",
                "exception_type": type(exc).__name__,
            }
        info = _merge_guard_result_info(raw)
        evidence["stages"].append(
            {
                "stage": stage,
                "returncode": info["returncode"],
                "stdout_sha256": hashlib.sha256(
                    info["stdout"].encode("utf-8")
                ).hexdigest(),
                "stderr_sha256": hashlib.sha256(
                    info["stderr"].encode("utf-8")
                ).hexdigest(),
            }
        )
        return info

    def remote_ref(
        stage: str, root: Path, ref_name: str
    ) -> tuple[str | None, dict[str, Any]]:
        info = run(stage, root, ["ls-remote", "origin", ref_name])
        fields = info["stdout"].strip().split() if info["returncode"] == 0 else []
        sha = (
            fields[0]
            if len(fields) == 2
            and fields[1] == ref_name
            and _SHA40_RE.fullmatch(fields[0]) is not None
            else None
        )
        return sha, info

    def validate_effective_push_urls(root: Path) -> None:
        info = run(
            "verify-effective-push-urls",
            root,
            ["remote", "get-url", "--push", "--all", "origin"],
        )
        if info["returncode"] != 0:
            raise RuntimeError(
                "exact PR-head convergence cannot resolve effective push URLs"
            )
        raw_lines = info["stdout"].splitlines()
        push_urls = [line.strip() for line in raw_lines]
        if not push_urls or any(not url for url in push_urls):
            raise RuntimeError(
                "exact PR-head convergence effective push URLs are invalid"
            )
        push_url_digests: list[str] = []
        for push_url in push_urls:
            try:
                push_identity = _merge_guard_github_repository_identity(push_url)
            except RuntimeError as exc:
                raise RuntimeError(
                    "exact PR-head convergence effective push URL is not canonical GitHub"
                ) from exc
            if push_identity.casefold() != repo_slug.casefold():
                raise RuntimeError(
                    "exact PR-head convergence effective push URL repository drift"
                )
            push_login = _pr_head_cas_github_ssh_login(push_url, repo_slug)
            if push_login is None:
                raise RuntimeError(
                    "exact PR-head convergence requires canonical SSH GitHub effective push URLs"
                )
            if push_login != origin_login:
                raise RuntimeError(
                    "exact PR-head convergence effective push URL SSH principal drift"
                )
            push_url_digests.append(
                hashlib.sha256(push_url.encode("utf-8")).hexdigest()
            )
        evidence["effective_push_url_count"] = len(push_urls)
        evidence["effective_push_url_digests_sha256"] = _sha256_json(
            sorted(push_url_digests)
        )

    temp_root = Path(tempfile.mkdtemp(prefix="grabowski-pr-head-converge-"))
    try:
        for stage, args in (
            ("init", ["init", "--quiet"]),
            ("disable-hooks", ["config", "core.hooksPath", "/dev/null"]),
            ("remote-add", ["remote", "add", "origin", remote_url]),
        ):
            info = run(stage, temp_root, args)
            if info["returncode"] != 0:
                raise RuntimeError(f"exact PR-head convergence {stage} failed")

        validate_effective_push_urls(temp_root)

        info = run(
            "fetch-bound-refs",
            temp_root,
            [
                "fetch",
                "--quiet",
                "--no-tags",
                "origin",
                f"{base_ref}:refs/converge/base",
                f"{head_ref}:refs/converge/head-branch",
                f"{pull_ref}:refs/converge/pr-head",
            ],
        )
        if info["returncode"] != 0:
            raise RuntimeError("exact PR-head convergence fetch-bound-refs failed")

        for stage, ref_name, expected in (
            ("verify-fetched-base", "refs/converge/base^{commit}", base_sha),
            (
                "verify-fetched-head-branch",
                "refs/converge/head-branch^{commit}",
                head_sha,
            ),
            ("verify-fetched-pr-head", "refs/converge/pr-head^{commit}", head_sha),
        ):
            info = run(stage, temp_root, ["rev-parse", ref_name])
            if info["returncode"] != 0 or info["stdout"].strip() != expected:
                raise RuntimeError(f"exact PR-head convergence {stage} drift")

        checkout = run(
            "checkout-head",
            temp_root,
            ["checkout", "--quiet", "--detach", "refs/converge/pr-head"],
        )
        if checkout["returncode"] != 0:
            raise RuntimeError("exact PR-head convergence checkout failed")
        merge_revision = "HEAD"
        merge_message = f"Merge exact base {base_sha[:12]} into PR #{pr_number}"
        identity_args = [
            "-c", "core.hooksPath=/dev/null",
            "-c", f"user.name={commit_identity['name']}",
            "-c", f"user.email={commit_identity['email']}",
        ]
        if conflict_plan is None:
            merged = run(
                "create-merge", temp_root,
                [*identity_args, "merge", "--no-ff", "-m", merge_message,
                 "refs/converge/base"],
            )
            if merged["returncode"] != 0:
                raise RuntimeError("exact PR-head convergence merge construction failed")
        else:
            merged = run(
                "prepare-conflict-merge", temp_root,
                [*identity_args, "-c", "rerere.enabled=false",
                 "-c", "rerere.autoupdate=false", "merge", "--no-ff",
                 "--no-commit", "refs/converge/base"],
            )
            inventory, resolved_tree = _prepare_pr_head_conflict_tree(
                run, temp_root, conflict_plan,
                head_sha=head_sha, base_sha=base_sha,
                merge_returncode=merged["returncode"],
            )
            evidence["conflict_resolution"] = {
                "mode": conflict_plan["mode"],
                "paths": inventory,
                "resolved_tree": resolved_tree,
                "selection": "prepared_exact_head_blobs",
            }
            if conflict_plan["mode"] == "preview":
                if resolved_tree is not None:
                    evidence["conflict_resolution"]["review_patch"] = _pr_head_conflict_review_patch(
                        run, temp_root, head_sha, resolved_tree,
                    )
                for stage, ref, expected in (
                    ("remote-base-preview", base_ref, base_sha),
                    ("remote-head-preview", head_ref, head_sha),
                    ("remote-pr-head-preview", pull_ref, head_sha),
                ):
                    observed, _ = remote_ref(stage, temp_root, ref)
                    if observed != expected:
                        raise RuntimeError("PR-head conflict preview remote binding drift")
                evidence.update(
                    status="conflict_preview",
                    explicit_effects=[],
                    effect_proven=False,
                    effect_not_applied_proven=True,
                )
                return {"returncode": 0, "stdout": "conflict preview only\n",
                        "stderr": ""}, evidence
            if resolved_tree is None:
                raise RuntimeError("PR-head conflict apply has no resolved tree")
            created = run(
                "commit-resolved-conflict-tree", temp_root,
                [*identity_args, "commit-tree", resolved_tree,
                 "-p", head_sha, "-p", base_sha, "-m", merge_message],
            )
            merge_revision = created["stdout"].strip()
            if created["returncode"] != 0 or _SHA40_RE.fullmatch(merge_revision) is None:
                raise RuntimeError("PR-head conflict merge commit construction failed")
        parents = run(
            "verify-merge-parents",
            temp_root,
            ["rev-list", "--parents", "-n", "1", merge_revision],
        )
        parent_fields = (
            parents["stdout"].strip().split() if parents["returncode"] == 0 else []
        )
        if len(parent_fields) != 3 or parent_fields[1:] != [head_sha, base_sha]:
            raise RuntimeError("exact PR-head convergence parent binding failed")
        merge_sha = parent_fields[0]
        if _SHA40_RE.fullmatch(merge_sha) is None:
            raise RuntimeError(
                "exact PR-head convergence merge commit identity invalid"
            )
        evidence["merge_sha"] = merge_sha
        merge_tree = run("verify-merge-tree", temp_root, ["rev-parse", f"{merge_revision}^{{tree}}"])
        merge_tree_sha = (
            merge_tree["stdout"].strip() if merge_tree["returncode"] == 0 else ""
        )
        if _SHA40_RE.fullmatch(merge_tree_sha) is None:
            raise RuntimeError("exact PR-head convergence merge tree identity invalid")
        if conflict_plan is not None and merge_tree_sha != conflict_plan["expected_tree"]:
            raise RuntimeError("PR-head conflict merge commit tree differs from preview")
        evidence["merge_tree_sha"] = merge_tree_sha

        base_before, _ = remote_ref("remote-base-pre-push", temp_root, base_ref)
        head_before, _ = remote_ref("remote-head-pre-push", temp_root, head_ref)
        pr_head_before, _ = remote_ref("remote-pr-head-pre-push", temp_root, pull_ref)
        if base_before != base_sha:
            raise RuntimeError("exact PR-head convergence base changed before dispatch")
        if head_before != head_sha:
            raise RuntimeError(
                "exact PR-head convergence head branch changed before dispatch"
            )
        if pr_head_before != head_sha:
            raise RuntimeError(
                "exact PR-head convergence PR head changed before dispatch"
            )

        if on_dispatch is not None:
            on_dispatch()
        push = run(
            "exact-head-cas-push",
            temp_root,
            [
                "push",
                "--porcelain",
                f"--force-with-lease={head_ref}:{head_sha}",
                "origin",
                f"{merge_revision}:{head_ref}",
            ],
            timeout=120,
        )

        base_after, _ = remote_ref("remote-base-post-push", temp_root, base_ref)
        head_after, _ = remote_ref("remote-head-post-push", temp_root, head_ref)
        pr_head_after, _ = remote_ref("remote-pr-head-post-push", temp_root, pull_ref)
        evidence["remote_readback"] = {
            "base_sha": base_after,
            "head_sha": head_after,
            "pr_head_sha": pr_head_after,
        }
        evidence["push_returncode"] = push["returncode"]
        if "exception_type" in push:
            evidence["push_exception_type"] = push["exception_type"]

        if head_after == merge_sha:
            evidence["effect_proven"] = True
            evidence["effect_not_applied_proven"] = False
            evidence["status"] = (
                "pushed_and_read_back"
                if push["returncode"] == 0
                else "push_response_ambiguous_recovered_applied"
            )
            # The published merge was constructed in temp_root, which is
            # discarded below. Import the exact, remotely proven object into
            # the original repository without advancing any checkout or ref.
            remote_status = evidence["status"]
            evidence["remote_effect_status"] = remote_status
            local_import = _import_published_head_object(
                repo_path, remote_url=remote_url, merge_sha=merge_sha,
                parent_fields=parent_fields, merge_tree_sha=merge_tree_sha, run=run,
            )
            evidence["local_object_import"] = local_import

            local_error = ""
            if local_import["status"] != "verified":
                evidence["status"] = f"{remote_status}_local_import_failed"
                local_error = (
                    "remote CAS publication proven; local object import failed; "
                    "read back the exact published head before import recovery; "
                    "do not repeat the push"
                )
            return {
                "returncode": 0,
                "stdout": "updated PR head via exact-base Git head CAS\n",
                "stderr": local_error,
            }, evidence

        evidence["push_failure"] = _pr_head_cas_push_failure_projection(
            push, head_ref=head_ref
        )
        # Absence of this push's effect is proven by target-specific refusal
        # evidence from the push response itself: a rejected ("!") porcelain
        # line for the head ref with a refusal summary (a stale lease or a
        # non-fast-forward is refused before sending, a remote rejection by
        # the server) and a failed push.  The post-push readback is recorded
        # as information only: readback equality alone could never prove
        # absence (an applied push may have been reverted by another actor),
        # and a head moved by a concurrent push does not weaken the refusal.
        if (
            evidence["push_failure"]["code"] in _PR_HEAD_CAS_NOT_APPLIED_CODES
            and push["returncode"] != 0
        ):
            evidence["effect_proven"] = False
            evidence["effect_not_applied_proven"] = True
            evidence["status"] = "not_applied_proven"
            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "exact-base head CAS was not applied",
            }, evidence

        evidence["effect_proven"] = False
        evidence["effect_not_applied_proven"] = False
        evidence["status"] = "outcome_unknown"
        return {
            "returncode": 2,
            "stdout": "",
            "stderr": "exact-base head CAS outcome is unknown after readback",
        }, evidence
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def _exact_base_git_cas_merge(
    repo_path: Path,
    *,
    repo_slug: str,
    base_branch: str,
    base_sha: str,
    head_sha: str,
    head_branch: str,
    pr_number: int,
    github_runner: Any,
    git_runner: Any = _merge_guard_git_command,
    on_dispatch: Any | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if _GITHUB_REPOSITORY_RE.fullmatch(repo_slug) is None:
        raise RuntimeError("exact-base merge repository identity is invalid")
    if _SHA40_RE.fullmatch(base_sha) is None or _SHA40_RE.fullmatch(head_sha) is None:
        raise RuntimeError("exact-base merge requires canonical commit SHAs")
    if type(pr_number) is not int or pr_number <= 0:
        raise RuntimeError("exact-base merge pull request number is invalid")
    if not isinstance(head_branch, str) or not head_branch.strip():
        raise RuntimeError("exact-base merge head branch is invalid")
    if head_branch == base_branch:
        raise RuntimeError("exact-base merge requires distinct base and head branches")
    ref = f"refs/heads/{base_branch}"
    head_ref = f"refs/heads/{head_branch}"
    pull_ref = f"refs/pull/{pr_number}/head"
    for candidate_ref, label in ((ref, "base"), (head_ref, "head")):
        ref_check = _merge_guard_result_info(
            git_runner(repo_path, ["check-ref-format", candidate_ref])
        )
        if ref_check["returncode"] != 0:
            raise RuntimeError(f"exact-base merge {label} ref is invalid")
    remote = _merge_guard_result_info(git_runner(repo_path, ["remote", "get-url", "origin"]))
    if remote["returncode"] != 0 or not remote["stdout"].strip():
        raise RuntimeError("exact-base merge cannot resolve origin")
    remote_url = remote["stdout"].strip()
    try:
        remote_identity = _merge_guard_github_repository_identity(remote_url)
    except RuntimeError as exc:
        raise RuntimeError("exact-base merge origin is not canonical GitHub") from exc
    if remote_identity.casefold() != repo_slug.casefold():
        raise RuntimeError("exact-base merge origin repository drift")
    if not (
        remote_url.startswith("git@github.com:")
        or remote_url.startswith("ssh://git@github.com/")
    ):
        raise RuntimeError("exact-base merge requires canonical SSH GitHub origin")
    evidence: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_exact_base_git_cas_merge",
        "repository": repo_slug,
        "base_branch": base_branch,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "head_branch": head_branch,
        "pull_request": pr_number,
        "remote_sha256": hashlib.sha256(remote_url.encode("utf-8")).hexdigest(),
        "protected_base_force_push": False,
        "head_branch_delete_with_expected_old_lease": True,
        "atomic_base_update_and_head_delete": True,
        "base_update_mode": "fast_forward_no_force",
        "explicit_effects": ["branch-deletion"],
        "verified_fast_forward_from_expected_base": True,
        "stages": [],
    }
    commit_identity, commit_identity_evidence, commit_identity_errors = (
        _exact_base_git_cas_commit_identity(repo_path, github_runner)
    )
    evidence["commit_identity"] = commit_identity_evidence
    if commit_identity_errors or commit_identity is None:
        raise RuntimeError("exact-base merge cannot resolve provider-compatible GitHub commit identity")

    def run(stage: str, root: Path, args: list[str], *, timeout: int = 60) -> dict[str, Any]:
        info = _merge_guard_result_info(git_runner(root, args, timeout=timeout))
        evidence["stages"].append(
            {
                "stage": stage,
                "returncode": info["returncode"],
                "stdout_sha256": hashlib.sha256(info["stdout"].encode("utf-8")).hexdigest(),
                "stderr_sha256": hashlib.sha256(info["stderr"].encode("utf-8")).hexdigest(),
            }
        )
        return info

    temp_root = Path(tempfile.mkdtemp(prefix="grabowski-captain-merge-"))
    try:
        for stage, args in (
            ("init", ["init", "--quiet"]),
            ("disable-hooks", ["config", "core.hooksPath", "/dev/null"]),
            ("remote-add", ["remote", "add", "origin", remote_url]),
            (
                "fetch-bound-refs",
                [
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "origin",
                    f"refs/heads/{base_branch}:refs/captain/base",
                    f"{head_ref}:refs/captain/head-branch",
                    f"{pull_ref}:refs/captain/pr-head",
                ],
            ),
        ):
            info = run(stage, temp_root, args)
            if info["returncode"] != 0:
                raise RuntimeError(f"exact-base merge {stage} failed")
        base_read = run(
            "verify-fetched-base", temp_root, ["rev-parse", "refs/captain/base^{commit}"]
        )
        head_branch_read = run(
            "verify-fetched-head-branch",
            temp_root,
            ["rev-parse", "refs/captain/head-branch^{commit}"],
        )
        pr_head_read = run(
            "verify-fetched-pr-head",
            temp_root,
            ["rev-parse", "refs/captain/pr-head^{commit}"],
        )
        if base_read["returncode"] != 0 or base_read["stdout"].strip() != base_sha:
            raise RuntimeError("exact-base merge fetched base drift")
        if (
            head_branch_read["returncode"] != 0
            or head_branch_read["stdout"].strip() != head_sha
        ):
            raise RuntimeError("exact-base merge fetched head branch drift")
        if (
            pr_head_read["returncode"] != 0
            or pr_head_read["stdout"].strip() != head_sha
        ):
            raise RuntimeError("exact-base merge fetched PR head drift")
        checkout = run(
            "checkout-base",
            temp_root,
            ["checkout", "--quiet", "--detach", "refs/captain/base"],
        )
        if checkout["returncode"] != 0:
            raise RuntimeError("exact-base merge checkout failed")
        merged = run(
            "create-merge",
            temp_root,
            [
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                f"user.name={commit_identity['name']}",
                "-c",
                f"user.email={commit_identity['email']}",
                "merge",
                "--no-ff",
                "-m",
                f"Merge pull request #{pr_number}",
                "refs/captain/pr-head",
            ],
        )
        if merged["returncode"] != 0:
            raise RuntimeError("exact-base merge construction failed")
        parents = run(
            "verify-merge-parents",
            temp_root,
            ["rev-list", "--parents", "-n", "1", "HEAD"],
        )
        parent_fields = parents["stdout"].strip().split() if parents["returncode"] == 0 else []
        if len(parent_fields) != 3 or parent_fields[1:] != [base_sha, head_sha]:
            raise RuntimeError("exact-base merge parent binding failed")
        merge_sha = parent_fields[0]
        if _SHA40_RE.fullmatch(merge_sha) is None:
            raise RuntimeError("exact-base merge commit identity invalid")
        evidence["merge_sha"] = merge_sha
        merge_tree = run("verify-merge-tree", temp_root, ["rev-parse", "HEAD^{tree}"])
        merge_tree_sha = merge_tree["stdout"].strip() if merge_tree["returncode"] == 0 else ""
        if _SHA40_RE.fullmatch(merge_tree_sha) is None:
            raise RuntimeError("exact-base merge tree identity invalid")
        evidence["merge_tree_sha"] = merge_tree_sha
        remote_head_before = run(
            "remote-head-branch-pre-push", temp_root, ["ls-remote", "origin", head_ref]
        )
        remote_head_before_fields = remote_head_before["stdout"].strip().split()
        if (
            remote_head_before["returncode"] != 0
            or len(remote_head_before_fields) != 2
            or remote_head_before_fields[0] != head_sha
            or remote_head_before_fields[1] != head_ref
        ):
            raise RuntimeError("exact-base merge head branch changed before dispatch")
        remote_pr_head_before = run(
            "remote-pr-head-pre-push", temp_root, ["ls-remote", "origin", pull_ref]
        )
        remote_pr_head_before_fields = remote_pr_head_before["stdout"].strip().split()
        if (
            remote_pr_head_before["returncode"] != 0
            or len(remote_pr_head_before_fields) != 2
            or remote_pr_head_before_fields[0] != head_sha
            or remote_pr_head_before_fields[1] != pull_ref
        ):
            raise RuntimeError("exact-base merge PR head changed before dispatch")
        remote_before = run(
            "remote-base-pre-push", temp_root, ["ls-remote", "origin", ref]
        )
        remote_before_fields = remote_before["stdout"].strip().split()
        if (
            remote_before["returncode"] != 0
            or len(remote_before_fields) != 2
            or remote_before_fields[0] != base_sha
            or remote_before_fields[1] != ref
        ):
            raise RuntimeError("exact-base merge base changed before dispatch")
        if on_dispatch is not None:
            on_dispatch()
        push = run(
            "atomic-cas-push",
            temp_root,
            [
                "push",
                "--porcelain",
                "--atomic",
                f"--force-with-lease={head_ref}:{head_sha}",
                "origin",
                f"HEAD:{ref}",
                f":{head_ref}",
            ],
            timeout=120,
        )
        if push["returncode"] != 0:
            evidence["status"] = "push_rejected_or_failed"
            return {
                "returncode": push["returncode"],
                "stdout": "",
                "stderr": "exact-base CAS push rejected or failed",
            }, evidence
        remote_after = run(
            "remote-base-post-push", temp_root, ["ls-remote", "origin", ref]
        )
        remote_after_fields = remote_after["stdout"].strip().split()
        if (
            remote_after["returncode"] != 0
            or len(remote_after_fields) != 2
            or remote_after_fields[0] != merge_sha
            or remote_after_fields[1] != ref
        ):
            evidence["status"] = "post_push_readback_mismatch"
            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "exact-base CAS push readback mismatch",
            }, evidence
        remote_head_after = run(
            "remote-head-branch-post-push", temp_root, ["ls-remote", "origin", head_ref]
        )
        if remote_head_after["returncode"] != 0 or remote_head_after["stdout"].strip():
            evidence["status"] = "post_push_head_branch_delete_mismatch"
            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "exact-base CAS head branch delete readback mismatch",
            }, evidence
        evidence["base_ref_readback_proven"] = True
        evidence["head_branch_delete_readback_proven"] = True
        evidence["status"] = "pushed_and_read_back"
        return {
            "returncode": 0,
            "stdout": "merged via exact-base Git CAS\n",
            "stderr": "",
        }, evidence
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


_BASE_UPDATE_GUARD_MAX_ACTIVE_RULES = 100
_BASE_UPDATE_GUARD_MAX_RULESETS = 16


def _github_json_call(
    repo_path: Path,
    github_runner: Any,
    args: list[str],
    *,
    label: str,
) -> tuple[Any | None, dict[str, Any], list[str]]:
    try:
        raw = github_runner(repo_path, args)
    except Exception as exc:
        return None, {
            "label": label,
            "command": ["gh", *args],
            "exception_type": type(exc).__name__,
        }, [f"{label}_exception:{type(exc).__name__}"]
    info = _merge_guard_result_info(raw)
    evidence = {
        "label": label,
        "command": ["gh", *args],
        "returncode": info["returncode"],
        "stdout_sha256": hashlib.sha256(info["stdout"].encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(info["stderr"].encode("utf-8")).hexdigest(),
    }
    if info["returncode"] != 0:
        stderr = info["stderr"].strip()
        no_required_checks = (
            label == "required_pr_checks"
            and info["returncode"] == 1
            and not info["stdout"].strip()
            and stderr.startswith("no required checks reported on the '")
            and stderr.endswith("' branch")
        )
        if no_required_checks:
            value: Any = []
            evidence["nonzero_empty_result"] = "no_required_checks_reported"
            evidence["value_sha256"] = _sha256_json(value)
            return value, evidence, []
        evidence["github_plan_limit"] = _github_rules_plan_limit_error(info["stderr"])
        return None, evidence, [f"{label}_query_failed"]
    try:
        value = json.loads(info["stdout"])
    except json.JSONDecodeError:
        return None, evidence, [f"{label}_invalid_json"]
    evidence["value_sha256"] = _sha256_json(value)
    return value, evidence, []


def required_pr_checks_probe(
    repo_path: Path,
    github_runner: Any,
    *,
    repo_slug: str,
    pr_number: int | str,
) -> dict[str, Any]:
    args = [
        "pr",
        "checks",
        str(pr_number),
        "--repo",
        repo_slug,
        "--required",
        "--json",
        "name,state,bucket",
    ]
    value, query, query_errors = _github_json_call(
        repo_path,
        github_runner,
        args,
        label="required_pr_checks",
    )
    probe: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_required_pr_checks_probe",
        "repository": repo_slug,
        "pull_request": int(pr_number),
        "query": query,
        "status": "unavailable" if query_errors else "unknown",
        "required_check_count": None,
        "non_passing_required_check_count": None,
        "required_check_names": [],
        "errors": list(query_errors),
    }
    if query_errors:
        return probe
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        probe["status"] = "unparseable"
        probe["errors"] = ["required_pr_checks_payload_invalid"]
        return probe
    checks = [dict(item) for item in value]
    non_passing = [item for item in checks if item.get("bucket") != "pass"]
    probe["required_check_count"] = len(checks)
    probe["non_passing_required_check_count"] = len(non_passing)
    probe["required_check_names"] = sorted(
        str(item.get("name"))
        for item in checks
        if isinstance(item.get("name"), str)
    )
    if non_passing:
        probe["status"] = "not_green"
        probe["errors"] = ["required_pr_checks_not_green"]
    else:
        probe["status"] = "green"
    return probe


REPOSITORY_POLICY_CI_SOURCE = "github repository policy check runs"


# The local authority is intentionally narrower than the hosted-policy fallback.
# Only this repository's unchanged protected-base policy authorizes it.
REPOSITORY_LOCAL_VALIDATION_CI_SOURCE = "repository policy local make validate"
_LOCAL_VALIDATION_TASK_ID = re.compile(r"[a-f0-9]{24}\Z")
_INFRA_LOCAL_GATE = (
    "- Ohne grünes lokales `make validate` auf dem exakten finalen Head kein Merge.\n"
    "- Vor dem Merge muss der vollständige Diff headgebunden geprüft und als Hash-Artefakt belegt sein.\n"
    "- GitHub-Workflowzustände sind im privaten `infra`-Repo nicht mergeautoritativ. Ein wegen privatem Repo, Billing oder Spending-Limit nicht gestarteter Workflow wird dokumentiert, blockiert einen lokal vollständig belegten Merge aber nicht.\n"
    "- Jeder Merge muss gegen den erwarteten Head geschützt und anschließend auf `main` zurückgelesen werden."
)
_LOCAL_VALIDATE_ARGV = ("make", "validate")
# py_compile explicitly writes cache files even with PYTHONDONTWRITEBYTECODE.
# This one fixed cache location changes neither targets nor validation flags.
_LOCAL_VALIDATE_CACHE_ARGV = (
    "make", "validate", "PYTHONPYCACHEPREFIX=/tmp/grabowski-validation-pycache",
)


def _infra_local_validation_policy_blob(
    repo_path: Path, *, repo_slug: str, base_sha: str, head_sha: str,
) -> str | None:
    """Recognize only the explicit, unchanged, protected-base Infra gate."""
    if repo_slug != "heimgewebe/infra":
        return None
    import grabowski_self_review_producer as producer

    def blob_at(revision: str) -> str:
        entry = producer._read_command(
            repo_path, ["ls-tree", "-z", revision, "--", "AGENTS.md"],
        )
        match = re.fullmatch(rb"100644 blob ([0-9a-f]{40})\tAGENTS\.md\x00", entry)
        if match is None:
            raise ValueError("local validation policy is not a regular Git blob")
        return match.group(1).decode("ascii")

    try:
        base_blob = blob_at(base_sha)
        text = producer._read_command(repo_path, ["cat-file", "blob", base_blob]).decode("utf-8")
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    sections = re.findall(r"(?m)^## Patch- und Merge-Gate\n([\s\S]*?)(?=\n## |\Z)", text)
    if len(sections) != 1 or sections[0].strip() != _INFRA_LOCAL_GATE:
        return None
    if blob_at(head_sha) != base_blob:
        raise ValueError("local validation policy changed in PR")
    return base_blob


def _trusted_local_validation_interpreter(executable: str) -> bool:
    import grabowski_self_review_execution as provenance

    if provenance._PYTHON_NIX.fullmatch(executable) is None:
        return False
    metadata = Path(executable).stat()
    return metadata.st_uid == 0 and not metadata.st_mode & 0o022


def _local_validation_task_evidence(
    repo_path: Path, *, repo_slug: str, base_sha: str, head_sha: str,
    head_branch: str, task_id: str,
) -> dict[str, Any]:
    """Reuse the server-owned native test role and its terminal provenance.

    A task id is a selector, not evidence. The immutable role invocation,
    exact current source binding, create-only receipt and server-owned
    lifecycle result must all agree. Never import code from the tested PR.
    """
    import grabowski_agent_role as role
    import grabowski_self_review_execution as provenance
    import grabowski_self_review_producer as producer

    if not isinstance(task_id, str) or _LOCAL_VALIDATION_TASK_ID.fullmatch(task_id) is None:
        raise ValueError("local validation task id invalid")
    row = producer._task_row(producer.TASK_DB, task_id)
    argv = json.loads(row["argv_json"])
    # Match the recorded invocation of the imported role. The guard never launches it.
    role_prefix = ["-I", "-B", "-m", role.__name__]
    if (
        not isinstance(argv, list) or len(argv) < 22
        or any(type(arg) is not str for arg in argv)
        or not _trusted_local_validation_interpreter(argv[0])
        or argv[1:5] != role_prefix
    ):
        raise ValueError("local validation task is not a trusted isolated native role")
    worktree = Path(row["cwd"])
    real, observed_repo = producer._managed_repository_identity(
        worktree, expected_repo=repo_slug,
    )
    if real != worktree or observed_repo != repo_slug:
        raise ValueError("local validation checkout identity changed")
    canonical, canonical_repo = merge_guard_repository_identity(real)
    if canonical != repo_path or canonical_repo != repo_slug:
        raise ValueError("local validation repository mismatch")
    if producer._read_command(real, ["symbolic-ref", "--short", "HEAD"]).decode().strip() != head_branch:
        raise ValueError("local validation branch mismatch")
    observed_head, diff, dirty = role.current_binding(real, base_sha)
    if observed_head != head_sha or dirty is not False:
        raise ValueError("local validation checkout is not the exact clean head")
    # Never accept a current index which hides tracked source changes.
    entries = producer._read_command(real, ["ls-files", "-v", "-z"])
    if any(not entry.startswith(b"H ") for entry in entries.split(b"\0") if entry):
        raise ValueError("local validation checkout has hidden index entries")
    tree = producer._read_command(real, ["rev-parse", f"{head_sha}^{{tree}}"]).decode().strip()
    canonical_tree = producer._read_command(
        repo_path, ["rev-parse", f"{head_sha}^{{tree}}"],
    ).decode().strip()
    if _SHA40_RE.fullmatch(tree) is None or tree != canonical_tree:
        raise ValueError("local validation source tree mismatch")
    prefix = [
        argv[0], *role_prefix,
        "--role", "tests", "--repository", str(real),
        "--expected-head", head_sha, "--expected-base-head", base_sha,
        "--expected-diff-sha256", diff, "--expected-dirty", "false", "--output",
    ]
    if argv[:len(prefix)] != prefix or len(argv) <= len(prefix) + 2:
        raise ValueError("local validation native role binding mismatch")
    output = Path(argv[len(prefix)])
    root = Path.home() / ".local/state/grabowski/local-validation"
    if (
        not output.is_absolute() or output.parent != root
        or output.resolve(strict=True) != output or output.suffix != ".json"
        or not re.fullmatch(r"[a-f0-9]{32,64}\.json", output.name)
    ):
        raise ValueError("local validation receipt path invalid")
    command = argv[len(prefix) + 2:]
    if argv[len(prefix) + 1] != "--" or tuple(command) not in (
        _LOCAL_VALIDATE_ARGV, _LOCAL_VALIDATE_CACHE_ARGV,
    ):
        raise ValueError("local validation must run the full make validate target")
    origin = producer._candidate_task_evidence(task_id, row["argv_sha256"], real)
    receipt = provenance._read_private_json(output)
    digest = receipt.get("receipt_sha256")
    expected = {
        "schema_version": 1, "role": "tests",
        "expected_head": head_sha, "expected_base_head": base_sha,
        "expected_diff_sha256": diff, "expected_dirty": False,
        "head_before": head_sha, "head_after": head_sha, "diff_after": diff,
        "worktree_dirty_after": False, "argv_sha256": role.digest(command),
        "sandbox": role.SANDBOX_LABEL, "returncode": 0,
        "index_visibility": role.VALIDATION_INDEX_CHECK,
    }
    if (
        not isinstance(digest, str) or digest != role.digest({
            key: value for key, value in receipt.items() if key != "receipt_sha256"
        })
        or type(receipt.get("returncode")) is not int
        or any(receipt.get(key) != value for key, value in expected.items())
        or receipt.get("error") is not None
    ):
        raise ValueError("local validation native receipt invalid")
    if role.current_binding(real, base_sha) != (head_sha, diff, False):
        raise ValueError("local validation checkout changed during verification")
    return {
        "task_id": task_id, "task_argv_sha256": row["argv_sha256"],
        "lifecycle_receipt_sha256": origin["outcome"]["receipt_sha256"],
        "test_receipt_sha256": digest, "tree_sha": tree, "role_diff_sha256": diff,
    }


def _repository_policy_expected_checks(
    repo_path: Path, *, repo_slug: str, base_sha: str, head_sha: str,
) -> tuple[str, ...]:
    # The installed gate owns policy derivation. Never import proposed PR code.
    import pr_review_gate as gate

    names = gate.expected_check_names_for_repo(
        repo_path, repo_name=repo_slug, head_repo_name=repo_slug,
        base_sha=base_sha, head_sha=head_sha,
    )
    if set(names) & gate.BASE_BOUND_REQUIRED_CHECK_NAMES:
        # Specialized checks have additional provenance requirements; do not
        # replace those with generic CheckRun metadata.
        raise ValueError("specialized base-bound checks require their native gate")
    return names


def _current_retry_check(
    repo_path: Path, github_runner: Any, *, repo_slug: str, head_sha: str,
    name: str, matches: list[dict[str, Any]], queries: list[Any],
) -> dict[str, Any] | None:
    """Resolve duplicates only when authoritative Actions attempts explain all of them."""
    repo_url = f"https://api.github.com/repos/{repo_slug}"
    run_ids = set()
    suite_ids = set()
    check_ids = set()
    for item in matches:
        check_id = item.get("id")
        app = item.get("app")
        suite = item.get("check_suite")
        url = item.get("details_url")
        if (
            type(check_id) is not int or check_id < 1 or check_id in check_ids
            or item.get("head_sha") != head_sha
            or not isinstance(app, dict) or app.get("slug") != "github-actions"
            or not isinstance(app.get("owner"), dict) or app["owner"].get("login") != "github"
            or not isinstance(suite, dict) or type(suite.get("id")) is not int or suite["id"] < 1
            or not isinstance(url, str)
        ):
            return None
        match = re.fullmatch(
            rf"https://github\.com/{re.escape(repo_slug)}/actions/runs/([1-9][0-9]*)/job/{check_id}",
            url,
        )
        if match is None:
            return None
        run_ids.add(int(match.group(1)))
        suite_ids.add(suite["id"])
        check_ids.add(check_id)
    if len(run_ids) != 1 or len(suite_ids) != 1:
        return None
    run_id = next(iter(run_ids))
    suite_id = next(iter(suite_ids))
    run_endpoint = f"repos/{repo_slug}/actions/runs/{run_id}"
    jobs, query, errors = _github_json_call(
        repo_path, github_runner, ["api", run_endpoint + "/jobs?filter=all&per_page=100"],
        label="repository_policy_ci_retry_jobs",
    )
    queries.append(query)
    if (
        errors or not isinstance(jobs, dict)
        or type(jobs.get("total_count")) is not int
        or not isinstance(jobs.get("jobs"), list)
        or not 1 <= jobs["total_count"] <= 100
        or jobs["total_count"] != len(jobs["jobs"])
        or any(not isinstance(job, dict) for job in jobs["jobs"])
    ):
        return None
    named_jobs = [job for job in jobs["jobs"] if job.get("name") == name]
    if (
        len(named_jobs) != len(matches)
        or any(type(job.get("id")) is not int for job in named_jobs)
        or {job["id"] for job in named_jobs} != check_ids
    ):
        return None
    jobs_by_id = {job["id"]: job for job in named_jobs}
    attempts = {}
    for item in matches:
        job = jobs_by_id[item["id"]]
        attempt = job.get("run_attempt")
        if (
            type(attempt) is not int or attempt < 1 or attempt in attempts
            or job.get("run_id") != run_id or job.get("head_sha") != head_sha
            or job.get("check_run_url") != f"{repo_url}/check-runs/{item['id']}"
            or job.get("html_url") != item["details_url"]
            or job.get("status") != item.get("status")
            or job.get("conclusion") != item.get("conclusion")
        ):
            return None
        attempts[attempt] = item
    newest = max(attempts)
    if any(item.get("status") != "completed" for n, item in attempts.items() if n != newest):
        return None
    run, query, errors = _github_json_call(
        repo_path, github_runner, ["api", run_endpoint],
        label="repository_policy_ci_retry_run",
    )
    queries.append(query)
    # Check after reading jobs: a newly started rerun must never be hidden
    # by an earlier complete CheckRun listing.
    if (
        errors or not isinstance(run, dict)
        or run.get("id") != run_id or run.get("check_suite_id") != suite_id
        or run.get("head_sha") != head_sha or run.get("run_attempt") != newest
        or run.get("status") != "completed"
        or not isinstance(run.get("repository"), dict)
        or run["repository"].get("full_name") != repo_slug
        or not isinstance(run.get("head_repository"), dict)
        or run["head_repository"].get("full_name") != repo_slug
    ):
        return None
    return attempts[newest]


def repository_policy_ci_probe(
    repo_path: Path,
    github_runner: Any,
    *,
    repo_slug: str,
    pr_number: int,
    base_branch: str,
    base_sha: str,
    head_branch: str,
    head_sha: str,
    is_cross_repository: bool,
    merge_state: str,
    base_update_guard: dict[str, Any] | None,
    required_checks: dict[str, Any],
    local_validation_task_id: str | None = None,
) -> dict[str, Any]:
    """Prove non-server-enforced CI only on the existing private CAS route.

    Callers must supply the live verified guard and bracket this observation
    with exact PR identity checks. An empty required-check set is never green
    repository CI by itself. Provider failure is not an empty set.
    """
    probe: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_repository_policy_ci_probe",
        "source": REPOSITORY_POLICY_CI_SOURCE,
        "repository": repo_slug,
        "pull_request": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "status": "blocked",
        "required_check_count": None,
        "required_check_names": [],
        "errors": [],
    }

    def block(reason: str) -> dict[str, Any]:
        probe["errors"] = [reason]
        return probe

    if (
        not isinstance(base_update_guard, dict)
        or base_update_guard.get("mode") != "exact_base_git_cas"
        or base_update_guard.get("github_rules_api_plan_limited") is not True
        or base_update_guard.get("private_repository") is not True
        or base_update_guard.get("merge_commit_allowed") is not True
        or base_update_guard.get("repository") != repo_slug
        or base_update_guard.get("base_branch") != base_branch
        or is_cross_repository is not False
        or merge_state not in ("CLEAN", "UNSTABLE")
        or not isinstance(repo_slug, str)
        or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_slug) is None
        or type(pr_number) is not int or pr_number < 1
        or not all(
            isinstance(sha, str) and _SHA40_RE.fullmatch(sha) is not None
            for sha in (head_sha, base_sha)
        )
        or not all(isinstance(branch, str) and branch for branch in (head_branch, base_branch))
        or required_checks.get("status") != "green"
        or type(required_checks.get("required_check_count")) is not int
        or required_checks.get("required_check_count") != 0
        or required_checks.get("required_check_names") != []
    ):
        return block("repository_policy_ci_route_not_eligible")

    # A real protected-base policy can require local rather than hosted CI.
    # This never runs for repositories with actual required GitHub checks.
    try:
        local_policy = _infra_local_validation_policy_blob(
            repo_path, repo_slug=repo_slug, base_sha=base_sha, head_sha=head_sha,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return block("repository_local_validation_policy_drift")
    if local_validation_task_id is not None or local_policy is not None:
        probe["source"] = REPOSITORY_LOCAL_VALIDATION_CI_SOURCE
        if local_policy is None or base_branch != "main":
            return block("repository_local_validation_policy_not_authorized")
        if (
            not isinstance(local_validation_task_id, str)
            or _LOCAL_VALIDATION_TASK_ID.fullmatch(local_validation_task_id) is None
        ):
            return block("repository_local_validation_task_required")
        try:
            local_evidence = _local_validation_task_evidence(
                repo_path, repo_slug=repo_slug, base_sha=base_sha, head_sha=head_sha,
                head_branch=head_branch, task_id=local_validation_task_id,
            )
        except (OSError, RuntimeError, TypeError, ValueError, KeyError, subprocess.SubprocessError):
            return block("repository_local_validation_evidence_invalid")
        binding = {
            "repository": repo_slug, "pull_request": pr_number,
            "base_branch": base_branch, "base_sha": base_sha,
            "head_branch": head_branch, "head_sha": head_sha,
            "policy_blob": local_policy, "local_validation": local_evidence,
            "github_required_check_count": 0,
        }
        probe.update({
            "status": "green", "required_check_count": 1,
            "required_check_names": ["local make validate"],
            "github_required_check_count": 0,
            "binding_sha256": _sha256_json(binding), "binding": binding,
            "local_validation_task_id": local_validation_task_id,
        })
        return probe

    # Optional hosted failures may coexist with valid local evidence only.
    if merge_state != "CLEAN":
        return block("repository_policy_ci_route_not_eligible")

    try:
        names = _repository_policy_expected_checks(
            repo_path, repo_slug=repo_slug, base_sha=base_sha, head_sha=head_sha,
        )
    except Exception:
        return block("repository_policy_ci_expected_checks_unavailable")
    if (
        not isinstance(names, tuple) or not names
        or any(not isinstance(name, str) or not name.strip() for name in names)
        or len(set(names)) != len(names)
    ):
        return block("repository_policy_ci_expected_checks_invalid")

    endpoint = f"repos/{repo_slug}/commits/{head_sha}/check-runs?filter=all&per_page=100"
    value, query, errors = _github_json_call(
        repo_path, github_runner, ["api", endpoint],
        label="repository_policy_ci_check_runs",
    )
    probe["query"] = query
    if errors:
        return block("repository_policy_ci_check_runs_unavailable")
    if (
        not isinstance(value, dict)
        or type(value.get("total_count")) is not int
        or not isinstance(value.get("check_runs"), list)
        or not 1 <= value["total_count"] <= 100
        or value["total_count"] != len(value["check_runs"])
        or any(not isinstance(item, dict) for item in value["check_runs"])
    ):
        return block("repository_policy_ci_check_runs_incomplete")
    expected = set(names)
    by_name = {name: [] for name in names}
    for item in value["check_runs"]:
        name = item.get("name")
        if not isinstance(name, str):
            return block("repository_policy_ci_check_run_invalid")
        if name in expected:
            by_name[name].append(item)
    repo_url = f"https://api.github.com/repos/{repo_slug}"
    observations = []
    for name in sorted(names):
        matches = by_name[name]
        if not matches:
            return block("repository_policy_ci_required_check_missing_or_ambiguous")
        item = matches[0] if len(matches) == 1 else _current_retry_check(
            repo_path, github_runner, repo_slug=repo_slug, head_sha=head_sha,
            name=name, matches=matches, queries=probe.setdefault("retry_queries", []),
        )
        if item is None:
            return block("repository_policy_ci_required_check_missing_or_ambiguous")
        app = item.get("app")
        pulls = item.get("pull_requests")
        if (
            type(item.get("id")) is not int or item["id"] < 1
            or item.get("head_sha") != head_sha
            or item.get("status") != "completed"
            or item.get("conclusion") != "success"
            or not isinstance(app, dict)
            or app.get("slug") != "github-actions"
            or not isinstance(app.get("owner"), dict)
            or app["owner"].get("login") != "github"
            or not isinstance(pulls, list)
        ):
            return block("repository_policy_ci_required_check_not_exact_success")
        bound = []
        for pull in pulls:
            if not isinstance(pull, dict) or pull.get("number") != pr_number:
                continue
            if pull.get("url") != f"{repo_url}/pulls/{pr_number}":
                continue
            sides = (("base", base_branch, base_sha), ("head", head_branch, head_sha))
            if all(
                isinstance(pull.get(side), dict)
                and pull[side].get("ref") == ref
                and pull[side].get("sha") == sha
                and isinstance(pull[side].get("repo"), dict)
                and pull[side]["repo"].get("url") == repo_url
                for side, ref, sha in sides
            ):
                bound.append(pull)
        if len(bound) != 1:
            return block("repository_policy_ci_required_check_pr_binding_invalid")
        observations.append({"name": name, "id": item["id"]})
    if len({item["id"] for item in observations}) != len(observations):
        return block("repository_policy_ci_check_run_identity_ambiguous")
    binding = {
        "repository": repo_slug, "pull_request": pr_number,
        "base_branch": base_branch, "base_sha": base_sha,
        "head_branch": head_branch, "head_sha": head_sha,
        "required_checks": observations,
    }
    probe.update({
        "status": "green", "required_check_count": len(names),
        "required_check_names": sorted(names),
        "binding_sha256": _sha256_json(binding),
        "binding": binding,
    })
    return probe


def _normalize_active_rule_pages(value: Any) -> tuple[list[Any] | None, int]:
    if not isinstance(value, list):
        return None, 0
    if not value:
        return [], 0
    if all(isinstance(item, dict) for item in value):
        return list(value), 1
    if not all(isinstance(page, list) for page in value):
        return None, 0
    flattened: list[Any] = []
    for page in value:
        flattened.extend(page)
    return flattened, len(value)


def _ruleset_detail_endpoint(active_rule: dict[str, Any]) -> str | None:
    ruleset_id = active_rule.get("ruleset_id")
    source_type = active_rule.get("ruleset_source_type")
    source = active_rule.get("ruleset_source")
    if type(ruleset_id) is not int or ruleset_id <= 0 or not isinstance(source, str):
        return None
    if source_type == "Repository" and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", source):
        return f"repos/{source}/rulesets/{ruleset_id}"
    if source_type == "Organization" and re.fullmatch(r"[A-Za-z0-9_.-]+", source):
        return f"orgs/{source}/rulesets/{ruleset_id}"
    if source_type == "Enterprise" and re.fullmatch(r"[A-Za-z0-9_.-]+", source):
        return f"enterprises/{source}/rulesets/{ruleset_id}"
    return None


def _strict_status_rule(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict) or value.get("type") != "required_status_checks":
        return None
    parameters = value.get("parameters")
    if not isinstance(parameters, dict):
        return None
    checks = parameters.get("required_status_checks")
    if parameters.get("strict_required_status_checks_policy") is not True:
        return None
    if not isinstance(checks, list) or not checks:
        return None
    normalized_checks: list[dict[str, Any]] = []
    for check in checks:
        if not isinstance(check, dict):
            return None
        context = check.get("context")
        integration_id = check.get("integration_id")
        if not isinstance(context, str) or not context.strip():
            return None
        if integration_id is not None and type(integration_id) is not int:
            return None
        normalized_checks.append(
            {"context": context.strip(), "integration_id": integration_id}
        )
    return {
        "strict_required_status_checks_policy": True,
        "required_status_checks": sorted(
            normalized_checks,
            key=lambda item: (item["context"], item["integration_id"] or -1),
        ),
    }


def verify_github_base_update_guard(
    repo_path: Path,
    github_runner: Any,
    *,
    repo_slug: str,
    base_branch: str,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    """Prove a server-enforced, non-bypassable strict base-update barrier."""
    encoded_branch = quote(base_branch, safe="")
    active_args = [
        "api",
        "--method",
        "GET",
        "--paginate",
        "--slurp",
        "-f",
        f"per_page={_BASE_UPDATE_GUARD_MAX_ACTIVE_RULES}",
        f"repos/{repo_slug}/rules/branches/{encoded_branch}",
    ]
    active_payload, active_evidence, errors = _github_json_call(
        repo_path, github_runner, active_args, label="base_update_guard_active_rules"
    )
    active, active_page_count = _normalize_active_rule_pages(active_payload)
    active_evidence["page_count"] = active_page_count
    evidence: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_github_base_update_guard_evidence",
        "repository": repo_slug,
        "base_branch": base_branch,
        "active_rules": active_evidence,
        "rulesets": [],
    }
    if errors:
        if active_evidence.get("github_plan_limit") is True:
            fallback_args = [
                "api",
                f"repos/{repo_slug}",
                "--jq",
                '{"private":.private,"allow_merge_commit":.allow_merge_commit}',
            ]
            fallback_value, fallback_query, fallback_errors = _github_json_call(
                repo_path,
                github_runner,
                fallback_args,
                label="base_update_guard_plan_fallback_repository",
            )
            evidence["plan_fallback_repository"] = fallback_query
            if (
                not fallback_errors
                and isinstance(fallback_value, dict)
                and fallback_value.get("private") is True
                and fallback_value.get("allow_merge_commit") is True
            ):
                policy = {
                    "schema_version": 1,
                    "kind": "grabowski_github_base_update_guard",
                    "repository": repo_slug,
                    "base_branch": base_branch,
                    "mode": "exact_base_git_cas",
                    "github_rules_api_plan_limited": True,
                    "private_repository": True,
                    "merge_commit_allowed": True,
                    "does_not_establish": [
                        "server_enforced_branch_protection",
                        "absence_of_noncooperating_external_github_actors",
                        "semantic_correctness_of_required_status_checks",
                        "successful_future_push",
                        "atomic_pr_head_ref_compare_and_swap",
                    ],
                }
                policy["binding_sha256"] = _sha256_json(policy)
                evidence["policy_sha256"] = _sha256_json(policy)
                evidence["errors"] = []
                return policy, evidence, []
            fallback_codes = list(fallback_errors)
            fallback_codes.append("base_update_guard_plan_fallback_not_eligible")
            evidence["errors"] = fallback_codes
            return None, evidence, fallback_codes
        evidence["errors"] = list(errors)
        return None, evidence, errors
    if not isinstance(active, list):
        errors.append("base_update_guard_active_rules_not_list")
    elif len(active) > _BASE_UPDATE_GUARD_MAX_ACTIVE_RULES:
        errors.append("base_update_guard_active_rules_exceed_limit")
    if errors:
        evidence["errors"] = list(errors)
        return None, evidence, errors

    candidates: dict[int, dict[str, Any]] = {}
    for rule in active:
        if not isinstance(rule, dict):
            errors.append("base_update_guard_active_rule_invalid")
            continue
        strict = _strict_status_rule(rule)
        endpoint = _ruleset_detail_endpoint(rule)
        ruleset_id = rule.get("ruleset_id")
        if strict is None or endpoint is None or type(ruleset_id) is not int:
            continue
        candidates[ruleset_id] = {
            "active_rule": rule,
            "active_strict_rule": strict,
            "endpoint": endpoint,
        }
    if len(candidates) > _BASE_UPDATE_GUARD_MAX_RULESETS:
        errors.append("base_update_guard_candidate_rulesets_exceed_limit")
    if not candidates:
        errors.append("base_update_guard_strict_ruleset_missing")
    if errors:
        evidence["errors"] = list(errors)
        return None, evidence, errors

    accepted: list[dict[str, Any]] = []
    accepted_details: dict[int, Any] = {}
    rejection_codes: list[str] = []
    for ruleset_id in sorted(candidates):
        candidate = candidates[ruleset_id]
        detail_args = ["api", candidate["endpoint"]]
        detail, detail_evidence, detail_errors = _github_json_call(
            repo_path,
            github_runner,
            detail_args,
            label=f"base_update_guard_ruleset_{ruleset_id}",
        )
        record: dict[str, Any] = {
            "ruleset_id": ruleset_id,
            "active_rule_sha256": _sha256_json(candidate["active_rule"]),
            "query": detail_evidence,
            "accepted": False,
            "errors": list(detail_errors),
        }
        if detail_errors:
            rejection_codes.extend(detail_errors)
            evidence["rulesets"].append(record)
            continue
        detail_codes: list[str] = []
        if not isinstance(detail, dict) or detail.get("id") != ruleset_id:
            detail_codes.append("base_update_guard_ruleset_detail_invalid")
        else:
            if detail.get("enforcement") != "active":
                detail_codes.append("base_update_guard_ruleset_not_active")
            if detail.get("current_user_can_bypass") != "never":
                detail_codes.append("base_update_guard_current_actor_can_bypass")
            bypass_actors = detail.get("bypass_actors")
            if not isinstance(bypass_actors, list) or bypass_actors:
                detail_codes.append("base_update_guard_bypass_actors_present")
            detail_rules = detail.get("rules")
            strict_rules = (
                [item for item in detail_rules if _strict_status_rule(item) is not None]
                if isinstance(detail_rules, list)
                else []
            )
            if not strict_rules:
                detail_codes.append("base_update_guard_ruleset_strict_rule_missing")
        record["errors"] = detail_codes
        record["accepted"] = not detail_codes
        if isinstance(detail, dict):
            record["detail_sha256"] = _sha256_json(detail)
        evidence["rulesets"].append(record)
        if detail_codes:
            rejection_codes.extend(detail_codes)
            continue
        assert isinstance(detail, dict)
        accepted.append(
            {
                "ruleset_id": ruleset_id,
                "source_type": candidate["active_rule"].get("ruleset_source_type"),
                "source": candidate["active_rule"].get("ruleset_source"),
                "current_user_can_bypass": detail["current_user_can_bypass"],
                "strict_status_rule": candidate["active_strict_rule"],
                "detail_sha256": _sha256_json(detail),
            }
        )
        accepted_details[ruleset_id] = detail
    if not accepted:
        errors.append("base_update_guard_no_unbypassable_strict_ruleset")
        errors.extend(sorted(set(rejection_codes)))
        evidence["errors"] = list(errors)
        return None, evidence, errors

    (
        active_revalidated_payload,
        active_revalidation_evidence,
        active_revalidation_errors,
    ) = _github_json_call(
        repo_path,
        github_runner,
        active_args,
        label="base_update_guard_active_rules_revalidation",
    )
    active_revalidated, active_revalidation_page_count = (
        _normalize_active_rule_pages(active_revalidated_payload)
    )
    active_revalidation_evidence["page_count"] = active_revalidation_page_count
    evidence["active_rules_revalidation"] = active_revalidation_evidence
    errors.extend(active_revalidation_errors)
    if not active_revalidation_errors and active_revalidated is None:
        errors.append("base_update_guard_active_rules_revalidation_not_list")
    elif not active_revalidation_errors and active_revalidated != active:
        errors.append("base_update_guard_active_rules_drift")

    detail_revalidation_records: list[dict[str, Any]] = []
    if not errors:
        for accepted_ruleset in accepted:
            ruleset_id = int(accepted_ruleset["ruleset_id"])
            detail_revalidated, detail_revalidation_evidence, detail_revalidation_errors = (
                _github_json_call(
                    repo_path,
                    github_runner,
                    ["api", str(candidates[ruleset_id]["endpoint"])],
                    label=f"base_update_guard_ruleset_{ruleset_id}_revalidation",
                )
            )
            record = {
                "ruleset_id": ruleset_id,
                "query": detail_revalidation_evidence,
                "errors": list(detail_revalidation_errors),
                "matches_initial_detail": False,
            }
            errors.extend(detail_revalidation_errors)
            if not detail_revalidation_errors:
                record["matches_initial_detail"] = (
                    detail_revalidated == accepted_details[ruleset_id]
                )
                if not record["matches_initial_detail"]:
                    errors.append(
                        f"base_update_guard_ruleset_detail_drift:{ruleset_id}"
                    )
            detail_revalidation_records.append(record)
    evidence["ruleset_detail_revalidation"] = detail_revalidation_records
    if errors:
        evidence["errors"] = list(errors)
        return None, evidence, errors

    policy: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_github_base_update_guard",
        "repository": repo_slug,
        "base_branch": base_branch,
        "mode": "strict_required_status_checks_ruleset",
        "accepted_rulesets": accepted,
        "active_rules_sha256": _sha256_json(active),
        "does_not_establish": [
            "absence_of_external_ruleset_changes_after_observation",
            "absence_of_noncooperating_external_github_actors",
            "semantic_correctness_of_required_status_checks",
            "exact_base_ref_compare_and_swap",
        ],
    }
    policy["binding_sha256"] = _sha256_json(policy)
    # Reuse the complete, revalidated branch rules rather than querying
    # GraphQL for a queue which is not configured. Unknown is not absence.
    evidence["merge_queue_present"] = (
        any(rule["type"] == "merge_queue" for rule in active)
        if all(isinstance(rule.get("type"), str) and rule["type"].strip() for rule in active)
        else None
    )
    evidence["merge_queue_methods"] = [
        rule.get("parameters", {}).get("merge_method")
        if isinstance(rule.get("parameters"), dict) else None
        for rule in active if rule.get("type") == "merge_queue"
    ]
    evidence["policy_sha256"] = _sha256_json(policy)
    evidence["errors"] = []
    return policy, evidence, []


def _github_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _github_actor(value: Any) -> str:
    if isinstance(value, dict):
        login = value.get("login")
        if isinstance(login, str):
            return login.strip().lower()
    if isinstance(value, str):
        return value.strip().lower()
    return ""


def _github_actor_identity(value: Any) -> str:
    """Canonicalize GitHub bot aliases without weakening actor allowlisting."""
    return _github_actor(value).removesuffix("[bot]")


def _verified_decision_review_diff_aliases(
    bindings: dict[str, Any],
    live_diff: dict[str, Any] | None,
) -> list[str] | None:
    """Accept only identities re-derived from the current live PR diff.

    Decision-bound reviews may sign GitHub's raw provider bytes even when the
    Captain action and self-review sign the canonicalized equivalent.  Neither
    a caller-provided alias nor a local fallback establishes those raw bytes.
    """
    aliases = [
        str(bindings["canonical_diff_sha256"]),
        str(bindings["previous_canonical_diff_sha256"]),
    ]
    provider = (
        live_diff.get("provider_attempt")
        if isinstance(live_diff, dict) else None
    )
    raw_sha = bindings.get("raw_diff_sha256")
    if (
        isinstance(provider, dict)
        and isinstance(raw_sha, str)
        and _SHA256_RE.fullmatch(raw_sha) is not None
        and bindings.get("diff_identity_mode") == "canonical"
        and live_diff.get("source") in {
            "raw-command-bytes",
            "utf8-runner-text-exact-fallback",
        }
        and live_diff.get("returncode") == 0
        and provider.get("returncode") == 0
        and provider.get("stdout_sha256") == raw_sha
        and live_diff.get("raw_sha256") == raw_sha
        and live_diff.get("sha256") == bindings.get("canonical_diff_sha256")
    ):
        aliases.append(raw_sha)
    return [
        digest for digest in dict.fromkeys(aliases)
        if digest != str(bindings["diff_sha256"])
    ] or None


class CaptainMergeGuardRunner:
    def __init__(
        self,
        *,
        repo_path: Path,
        action: dict[str, Any],
        parameters: dict[str, Any],
        github_runner: Any,
        resource_authority: MergeGuardResourceAuthority,
        execution_intent_sha256: str,
        lease_owner_id: str,
        server_actor_identity: dict[str, Any] | None = None,
        server_task_lease_delegation: dict[str, Any] | None = None,
        server_operator_lease_delegation: dict[str, Any] | None = None,
        server_bureau_run_lease_delegation: dict[str, Any] | None = None,
    ) -> None:
        self.action = action
        self.parameters = parameters
        self.requested_repo_path = repo_path.resolve()
        self.repository_binding_error: str | None = None
        self.repository_binding_source = "unresolved"
        try:
            self.repo_path, self.repository_binding_source = (
                resolve_captain_merge_repository(
                    self.requested_repo_path,
                    repo_slug=str(action.get("target", {}).get("repo", "")),
                    allow_canonical_fallback=not (
                        isinstance(parameters.get("local_repo"), str)
                        and bool(str(parameters.get("local_repo")).strip())
                    ),
                )
            )
        except RuntimeError as exc:
            self.repo_path = self.requested_repo_path
            self.repository_binding_error = f"{type(exc).__name__}:{exc}"
        self.github_runner = github_runner
        self.resource_authority = _require_merge_guard_resource_authority(
            resource_authority
        )
        self.execution_intent_sha256 = execution_intent_sha256
        self.requested_lease_owner_id = lease_owner_id
        self.lease_owner_id = lease_owner_id
        self.lease_owner_source = "execution-intent-context"
        self.server_actor_identity: dict[str, Any] | None = None
        self.server_actor_identity_error = False
        self.server_task_lease_delegation: dict[str, Any] | None = None
        self.server_task_lease_delegation_error = False
        self.server_operator_lease_delegation: dict[str, Any] | None = None
        self.server_operator_lease_delegation_error = False
        self.server_bureau_run_lease_delegation: dict[str, Any] | None = None
        self.server_bureau_run_lease_delegation_error = False
        if server_actor_identity is not None:
            try:
                verified_actor = verify_server_runtime_actor_identity(server_actor_identity)
            except ValueError:
                self.lease_owner_id = ""
                self.server_actor_identity_error = True
            else:
                self.server_actor_identity = verified_actor
                self.lease_owner_id = str(verified_actor["owner_id"])
                self.lease_owner_source = "server-runtime-session-v1"
                if server_task_lease_delegation is not None:
                    try:
                        verified_delegation = verify_server_task_lease_delegation(
                            server_task_lease_delegation,
                            actor_identity=server_actor_identity,
                            captain_request_sha256_value=captain_request_sha256(parameters),
                        )
                    except ValueError:
                        self.lease_owner_id = ""
                        self.server_task_lease_delegation_error = True
                    else:
                        if verified_delegation["lease_owner_id"] != lease_owner_id:
                            self.lease_owner_id = ""
                            self.server_task_lease_delegation_error = True
                        else:
                            self.server_task_lease_delegation = verified_delegation
                            self.lease_owner_id = str(verified_delegation["lease_owner_id"])
                            self.lease_owner_source = "server-runtime-task-delegation-v1"
                if server_operator_lease_delegation is not None:
                    if server_task_lease_delegation is not None:
                        self.lease_owner_id = ""
                        self.server_operator_lease_delegation_error = True
                    else:
                        try:
                            verified_operator_delegation = (
                                verify_server_operator_lease_delegation(
                                    server_operator_lease_delegation,
                                    actor_identity=server_actor_identity,
                                    captain_request_sha256_value=captain_request_sha256(
                                        parameters
                                    ),
                                )
                            )
                        except ValueError:
                            self.lease_owner_id = ""
                            self.server_operator_lease_delegation_error = True
                        else:
                            if (
                                verified_operator_delegation["lease_owner_id"]
                                != lease_owner_id
                            ):
                                self.lease_owner_id = ""
                                self.server_operator_lease_delegation_error = True
                            else:
                                self.server_operator_lease_delegation = (
                                    verified_operator_delegation
                                )
                                self.lease_owner_id = str(
                                    verified_operator_delegation["lease_owner_id"]
                                )
                                self.lease_owner_source = (
                                    "server-runtime-operator-delegation-v1"
                                )
                if server_bureau_run_lease_delegation is not None:
                    if server_task_lease_delegation is not None or server_operator_lease_delegation is not None:
                        self.lease_owner_id = ""
                        self.server_bureau_run_lease_delegation_error = True
                    else:
                        try:
                            verified_bureau_delegation = verify_server_bureau_run_lease_delegation(
                                server_bureau_run_lease_delegation,
                                actor_identity=server_actor_identity,
                                captain_request_sha256_value=captain_request_sha256(parameters),
                            )
                        except ValueError:
                            self.lease_owner_id = ""
                            self.server_bureau_run_lease_delegation_error = True
                        else:
                            if verified_bureau_delegation["lease_owner_id"] != lease_owner_id:
                                self.lease_owner_id = ""
                                self.server_bureau_run_lease_delegation_error = True
                            else:
                                self.server_bureau_run_lease_delegation = verified_bureau_delegation
                                self.lease_owner_id = str(verified_bureau_delegation["lease_owner_id"])
                                self.lease_owner_source = "server-runtime-bureau-run-delegation-v1"
        self.owner_id: str | None = None
        self.resource_keys: list[str] = []
        self.held_resource_keys: list[str] = []
        self.acquisition: dict[str, Any] | None = None
        self.dispatch_called = False
        self.repository_policy_args: list[str] | None = None
        self.repository_policy_snapshot: dict[str, bool] | None = None
        self.branch_merge_policy_args: list[str] | None = None
        self.branch_merge_policy_snapshot: list[dict[str, Any]] | None = None
        does_not_establish = [
            "merge_authority",
            "review_completeness",
            "ci_freshness",
            "authorization",
            "absence_of_noncooperating_external_github_actors",
        ]
        if self.server_actor_identity is None:
            does_not_establish.append("server_authenticated_lease_owner_identity")
        if self.server_task_lease_delegation is not None:
            does_not_establish.append("task_creator_identity")
        if self.server_operator_lease_delegation is not None:
            does_not_establish.append("identity_of_original_lease_creator")
        if self.server_bureau_run_lease_delegation is not None:
            does_not_establish.append("identity_of_original_bureau_lease_creator")
        self.receipt: dict[str, Any] = {
            "schema_version": 1,
            "kind": "grabowski_captain_merge_lease_guard",
            "status": "not_reached",
            "contract_satisfied": False,
            "dispatch_called": False,
            "resource_keys": [],
            "local_repository_binding": {
                "source": self.repository_binding_source,
                "requested_path_sha256": hashlib.sha256(
                    str(self.requested_repo_path).encode("utf-8")
                ).hexdigest(),
                "resolved_path_sha256": (
                    hashlib.sha256(str(self.repo_path).encode("utf-8")).hexdigest()
                    if self.repository_binding_error is None
                    else None
                ),
                "target_repository": str(action.get("target", {}).get("repo", "")),
                "error": self.repository_binding_error,
            },
            "lease_owner_binding": {
                "source": self.lease_owner_source,
                "server_authenticated": self.server_actor_identity is not None,
                "identity_sha256": (
                    self.server_actor_identity.get("identity_sha256")
                    if self.server_actor_identity is not None
                    else None
                ),
                "task_id": (
                    self.server_task_lease_delegation.get("task_id")
                    if self.server_task_lease_delegation is not None
                    else None
                ),
                "delegation_sha256": (
                    (
                        self.server_task_lease_delegation
                        or self.server_operator_lease_delegation
                        or self.server_bureau_run_lease_delegation
                        or {}
                    ).get("delegation_sha256")
                ),
                "delegation_expires_at_unix": (
                    (
                        self.server_task_lease_delegation
                        or self.server_operator_lease_delegation
                        or self.server_bureau_run_lease_delegation
                        or {}
                    ).get("expires_at_unix")
                ),
                "delegation_kind": (
                    "task"
                    if self.server_task_lease_delegation is not None
                    else (
                        "direct_operator"
                        if self.server_operator_lease_delegation is not None
                        else (
                            "bureau_run"
                            if self.server_bureau_run_lease_delegation is not None
                            else None
                        )
                    )
                ),
                "delegated_resource_keys_sha256": (
                    (
                        self.server_task_lease_delegation
                        or self.server_operator_lease_delegation
                        or self.server_bureau_run_lease_delegation
                        or {}
                    ).get("resource_keys_sha256")
                ),
            },
            "does_not_establish": does_not_establish,
        }
        self.static_errors = self._static_binding_errors()
        if self.static_errors:
            self.receipt["status"] = "blocked_before_guard"
            self.receipt["errors"] = list(self.static_errors)

    def _revalidate_bureau_run_binding(self, *, phase: str) -> list[str]:
        delegation = self.server_bureau_run_lease_delegation
        if delegation is None:
            return []

        record: dict[str, Any] = {
            "phase": phase,
            "run_id": delegation["run_id"],
            "signed_coordination_sha256": delegation["coordination_sha256"],
            "status": "blocked",
            "errors": [],
        }
        errors: list[str] = []
        try:
            import grabowski_bureau_pickup

            evidence = (
                grabowski_bureau_pickup.server_bureau_run_lease_delegation_evidence(
                    str(delegation["run_id"])
                )
            )
        except Exception as exc:
            errors.append(
                "merge_guard_bureau_run_live_revalidation_failed:"
                + type(exc).__name__
            )
        else:
            record["observed_coordination_sha256"] = evidence.get(
                "coordination_sha256"
            )
            comparisons = (
                ("run_id", "merge_guard_bureau_run_identity_drift"),
                ("task_id", "merge_guard_bureau_run_task_binding_drift"),
                ("worker_id", "merge_guard_bureau_run_worker_binding_drift"),
                ("lease_owner_id", "merge_guard_bureau_run_owner_binding_drift"),
                (
                    "resource_keys_sha256",
                    "merge_guard_bureau_run_resource_binding_drift",
                ),
                (
                    "lease_bindings_sha256",
                    "merge_guard_bureau_run_lease_binding_drift",
                ),
            )
            for field, error in comparisons:
                if evidence.get(field) != delegation.get(field):
                    errors.append(error)
            if evidence.get("resource_keys") != delegation.get("resource_keys"):
                errors.append("merge_guard_bureau_run_resource_set_drift")

        record["errors"] = sorted(set(errors))
        record["status"] = "blocked" if errors else "passed"
        self.receipt.setdefault("bureau_run_binding_revalidations", []).append(record)
        return list(record["errors"])

    def _require_live_bureau_run_binding(
        self, *, phase: str, blocked_status: str
    ) -> None:
        errors = self._revalidate_bureau_run_binding(phase=phase)
        if not errors:
            return
        self.receipt["status"] = blocked_status
        self.receipt["contract_satisfied"] = False
        self.receipt["errors"] = errors
        raise RuntimeError(
            "merge guard Bureau run revalidation blocked: " + "; ".join(errors)
        )

    def _is_repository_policy_query(self, args: list[str]) -> bool:
        target_repo = str(self.action["target"].get("repo", ""))
        return (
            len(args) == 4
            and args[0] == "api"
            and args[1] == f"repos/{target_repo}"
            and args[2] == "--jq"
            and isinstance(args[3], str)
            and args[3].startswith("{")
            and args[3].endswith("}")
        )

    def _repository_policy_snapshot_info(
        self,
        result: Any,
        *,
        command: list[str],
    ) -> tuple[dict[str, bool] | None, dict[str, Any], list[str]]:
        info = _merge_guard_result_info(result)
        evidence = {
            "command": ["gh", *command],
            "returncode": info["returncode"],
            "stdout_sha256": hashlib.sha256(info["stdout"].encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(info["stderr"].encode("utf-8")).hexdigest(),
        }
        errors: list[str] = []
        if info["returncode"] != 0:
            errors.append("merge_guard_repository_policy_query_failed")
            return None, evidence, errors
        try:
            raw = json.loads(info["stdout"])
        except json.JSONDecodeError:
            errors.append("merge_guard_repository_policy_invalid_json")
            return None, evidence, errors
        if (
            not isinstance(raw, dict)
            or not raw
            or any(not isinstance(key, str) or not isinstance(value, bool) for key, value in raw.items())
        ):
            errors.append("merge_guard_repository_policy_invalid_shape")
            return None, evidence, errors
        snapshot = {key: raw[key] for key in sorted(raw)}
        evidence["settings"] = snapshot
        evidence["settings_sha256"] = _sha256_json(snapshot)
        return snapshot, evidence, errors

    def _capture_repository_policy_snapshot(
        self,
        args: list[str],
        result: Any,
    ) -> None:
        snapshot, evidence, errors = self._repository_policy_snapshot_info(
            result,
            command=args,
        )
        evidence["errors"] = list(errors)
        self.receipt["repository_policy_snapshot"] = evidence
        self.repository_policy_args = list(args)
        self.repository_policy_snapshot = snapshot

    def _revalidate_repository_policy(self) -> list[str]:
        if self.repository_policy_args is None or self.repository_policy_snapshot is None:
            errors = ["merge_guard_repository_policy_snapshot_missing"]
            self.receipt["repository_policy_revalidation"] = {"errors": errors}
            return errors
        try:
            raw = self.github_runner(self.repo_path, list(self.repository_policy_args))
        except Exception as exc:
            errors = [f"merge_guard_repository_policy_revalidation_exception:{type(exc).__name__}"]
            self.receipt["repository_policy_revalidation"] = {
                "command": ["gh", *self.repository_policy_args],
                "errors": errors,
            }
            return errors
        snapshot, evidence, errors = self._repository_policy_snapshot_info(
            raw,
            command=self.repository_policy_args,
        )
        evidence["initial_settings_sha256"] = _sha256_json(self.repository_policy_snapshot)
        if not errors and snapshot != self.repository_policy_snapshot:
            errors.append("merge_guard_repository_policy_drift")
        evidence["matched"] = not errors
        evidence["errors"] = list(errors)
        self.receipt["repository_policy_revalidation"] = evidence
        return errors

    def _explicit_merge_method_requested(self) -> bool:
        target = self.action.get("target")
        return isinstance(target, dict) and isinstance(target.get("merge_method"), str)

    def _is_branch_merge_policy_query(self, args: list[str]) -> bool:
        if not self._explicit_merge_method_requested():
            return False
        target = self.action["target"]
        encoded_branch = quote(str(target.get("base", "")), safe="")
        expected = [
            "api",
            "--method",
            "GET",
            "--paginate",
            "--slurp",
            "-f",
            "per_page=100",
            f"repos/{target.get('repo', '')}/rules/branches/{encoded_branch}",
        ]
        return args == expected

    def _branch_merge_policy_snapshot_info(
        self,
        result: Any,
        *,
        command: list[str],
    ) -> tuple[list[dict[str, Any]] | None, dict[str, Any], list[str]]:
        info = _merge_guard_result_info(result)
        evidence = {
            "command": ["gh", *command],
            "returncode": info["returncode"],
            "stdout_sha256": hashlib.sha256(info["stdout"].encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(info["stderr"].encode("utf-8")).hexdigest(),
        }
        errors: list[str] = []
        if info["returncode"] != 0:
            # Snapshot the exact plan-limit state and revalidate it at
            # dispatch; the CAS guard independently proves eligibility.
            if (
                self._explicit_merge_method_requested()
                and self.action["target"]["merge_method"] == "merge"
                and _github_rules_plan_limit_error(info["stderr"])
            ):
                snapshot = [{"type": "github_plan_limit_403"}]
                evidence["active_rules_state"] = "github_plan_limit_403"
                evidence["merge_policy_sha256"] = _sha256_json(snapshot)
                return snapshot, evidence, []
            errors.append("merge_guard_branch_merge_policy_query_failed")
            return None, evidence, errors
        try:
            raw = json.loads(info["stdout"])
        except json.JSONDecodeError:
            errors.append("merge_guard_branch_merge_policy_invalid_json")
            return None, evidence, errors
        if not isinstance(raw, list):
            errors.append("merge_guard_branch_merge_policy_invalid_shape")
            return None, evidence, errors
        if raw and all(isinstance(item, dict) for item in raw):
            rules = list(raw)
        elif all(isinstance(page, list) for page in raw):
            rules = [item for page in raw for item in page]
        else:
            errors.append("merge_guard_branch_merge_policy_invalid_pages")
            return None, evidence, errors
        if len(rules) > 1000 or any(not isinstance(rule, dict) for rule in rules):
            errors.append("merge_guard_branch_merge_policy_invalid_rules")
            return None, evidence, errors

        supported_methods = {"merge", "squash", "rebase"}
        projected_rules: list[dict[str, Any]] = []
        for rule in rules:
            rule_type = rule.get("type")
            if rule_type == "pull_request":
                parameters = rule.get("parameters")
                methods = (
                    parameters.get("allowed_merge_methods")
                    if isinstance(parameters, dict)
                    else None
                )
                if (
                    not isinstance(methods, list)
                    or not methods
                    or any(
                        not isinstance(method, str)
                        or method not in supported_methods
                        for method in methods
                    )
                ):
                    errors.append(
                        "merge_guard_branch_merge_policy_allowed_methods_invalid"
                    )
                    return None, evidence, errors
                projected_rules.append(
                    {
                        "type": "pull_request",
                        "allowed_merge_methods": sorted(set(methods)),
                    }
                )
            elif rule_type == "merge_queue":
                parameters = rule.get("parameters")
                merge_method = (
                    parameters.get("merge_method")
                    if isinstance(parameters, dict)
                    else None
                )
                normalized_method = (
                    merge_method.lower() if isinstance(merge_method, str) else None
                )
                if normalized_method not in supported_methods:
                    errors.append(
                        "merge_guard_branch_merge_policy_queue_method_invalid"
                    )
                    return None, evidence, errors
                projected_rules.append(
                    {
                        "type": "merge_queue",
                        "merge_method": normalized_method,
                    }
                )

        snapshot = sorted(projected_rules, key=_canonical_json)
        evidence["active_rule_count"] = len(rules)
        evidence["merge_policy_rule_count"] = len(snapshot)
        evidence["merge_policy_sha256"] = _sha256_json(snapshot)
        return snapshot, evidence, errors

    def _capture_branch_merge_policy_snapshot(
        self,
        args: list[str],
        result: Any,
    ) -> None:
        snapshot, evidence, errors = self._branch_merge_policy_snapshot_info(
            result, command=args
        )
        evidence["errors"] = list(errors)
        self.receipt["branch_merge_policy_snapshot"] = evidence
        self.branch_merge_policy_args = list(args)
        self.branch_merge_policy_snapshot = snapshot

    def _revalidate_branch_merge_policy(self) -> list[str]:
        if not self._explicit_merge_method_requested():
            return []
        if (
            self.branch_merge_policy_args is None
            or self.branch_merge_policy_snapshot is None
        ):
            errors = ["merge_guard_branch_merge_policy_snapshot_missing"]
            self.receipt["branch_merge_policy_revalidation"] = {"errors": errors}
            return errors
        try:
            raw = self.github_runner(
                self.repo_path, list(self.branch_merge_policy_args)
            )
        except Exception as exc:
            errors = [
                f"merge_guard_branch_merge_policy_revalidation_exception:{type(exc).__name__}"
            ]
            self.receipt["branch_merge_policy_revalidation"] = {
                "command": ["gh", *self.branch_merge_policy_args],
                "errors": errors,
            }
            return errors
        snapshot, evidence, errors = self._branch_merge_policy_snapshot_info(
            raw, command=self.branch_merge_policy_args
        )
        evidence["initial_rules_sha256"] = _sha256_json(
            self.branch_merge_policy_snapshot
        )
        if not errors and snapshot != self.branch_merge_policy_snapshot:
            errors.append("merge_guard_branch_merge_policy_drift")
        evidence["matched"] = not errors
        evidence["errors"] = list(errors)
        self.receipt["branch_merge_policy_revalidation"] = evidence
        return errors

    def _codex_api_json(
        self,
        args: list[str],
        *,
        label: str,
        observations: list[dict[str, Any]],
        errors: list[str],
    ) -> Any | None:
        try:
            raw = self.github_runner(self.repo_path, args)
        except Exception as exc:
            errors.append(
                f"merge_guard_codex_{label}_exception:{type(exc).__name__}"
            )
            observations.append(
                {
                    "label": label,
                    "command": ["gh", *args],
                    "exception_type": type(exc).__name__,
                }
            )
            return None
        info = _merge_guard_result_info(raw)
        observation = {
            "label": label,
            "command": ["gh", *args],
            "returncode": info["returncode"],
            "stdout_sha256": hashlib.sha256(
                info["stdout"].encode("utf-8")
            ).hexdigest(),
            "stderr_sha256": hashlib.sha256(
                info["stderr"].encode("utf-8")
            ).hexdigest(),
        }
        observations.append(observation)
        if info["returncode"] != 0:
            errors.append(f"merge_guard_codex_{label}_query_failed")
            return None
        try:
            return json.loads(info["stdout"])
        except json.JSONDecodeError:
            errors.append(f"merge_guard_codex_{label}_invalid_json")
            return None

    def _codex_bounded_pages(
        self,
        args: list[str],
        *,
        label: str,
        observations: list[dict[str, Any]],
        errors: list[str],
        max_pages: int = 1,
        max_items: int = 100,
    ) -> list[dict[str, Any]] | None:
        if (
            max_pages < 1
            or max_items < 1
            or args.count("--paginate") != 1
            or args.count("--slurp") != 1
        ):
            errors.append(f"merge_guard_codex_{label}_pages_invalid")
            return None
        page_args = [item for item in args if item not in {"--paginate", "--slurp"}]
        endpoint_indexes = [
            index
            for index, item in enumerate(page_args)
            if item.startswith(("repos/", "orgs/", "enterprises/"))
        ]
        if len(endpoint_indexes) != 1:
            errors.append(f"merge_guard_codex_{label}_pages_invalid")
            return None
        endpoint_index = endpoint_indexes[0]
        endpoint = page_args[endpoint_index]
        query_fields = (
            endpoint.split("?", 1)[1].split("&") if "?" in endpoint else []
        )
        if any(field.startswith("page=") for field in query_fields):
            errors.append(f"merge_guard_codex_{label}_pages_invalid")
            return None
        per_page_fields = [
            field for field in query_fields if field.startswith("per_page=")
        ]
        if per_page_fields != ["per_page=100"]:
            errors.append(f"merge_guard_codex_{label}_pages_invalid")
            return None

        flattened: list[dict[str, Any]] = []
        # Fetch at most the allowed pages plus one bounded sentinel page. The
        # sentinel proves that the history did not silently continue beyond the
        # configured bound without asking gh to eagerly paginate the full PR.
        for page_number in range(1, max_pages + 2):
            separator = "&" if "?" in endpoint else "?"
            current_args = list(page_args)
            current_args[endpoint_index] = f"{endpoint}{separator}page={page_number}"
            page = self._codex_api_json(
                current_args,
                label=label,
                observations=observations,
                errors=errors,
            )
            if not isinstance(page, list) or any(
                not isinstance(item, dict) for item in page
            ):
                errors.append(f"merge_guard_codex_{label}_pages_invalid")
                return None
            if page_number > max_pages:
                if page:
                    errors.append(f"merge_guard_codex_{label}_truncated")
                    return None
                break
            if len(flattened) + len(page) > max_items:
                errors.append(f"merge_guard_codex_{label}_truncated")
                return None
            flattened.extend(dict(item) for item in page)
            if not page:
                break
        return flattened

    def _codex_single_page(
        self,
        args: list[str],
        *,
        label: str,
        observations: list[dict[str, Any]],
        errors: list[str],
    ) -> list[dict[str, Any]] | None:
        return self._codex_bounded_pages(
            args,
            label=label,
            observations=observations,
            errors=errors,
        )

    def _codex_paginated_review_threads(
        self,
        *,
        owner: str,
        name: str,
        pr_number: int,
        observations: list[dict[str, Any]],
        errors: list[str],
    ) -> dict[str, Any] | None:
        nodes: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_cursors: set[str] = set()
        after: str | None = None
        pages = 0
        first_payload: dict[str, Any] | None = None

        while True:
            if pages >= _CODEX_THREAD_MAX_PAGES:
                errors.append("merge_guard_codex_threads_truncated")
                return None
            args = [
                "api",
                "graphql",
                "-f",
                f"query={_CODEX_THREADS_QUERY}",
                "-F",
                f"owner={owner}",
                "-F",
                f"name={name}",
                "-F",
                f"number={pr_number}",
            ]
            if after is not None:
                args.extend(["-f", f"after={after}"])
            payload = self._codex_api_json(
                args,
                label="threads",
                observations=observations,
                errors=errors,
            )
            if not isinstance(payload, dict):
                return None
            if first_payload is None:
                first_payload = payload
            try:
                connection = payload["data"]["repository"]["pullRequest"][
                    "reviewThreads"
                ]
            except (KeyError, TypeError):
                errors.append("merge_guard_codex_threads_shape_invalid")
                return None
            if not isinstance(connection, dict):
                errors.append("merge_guard_codex_threads_shape_invalid")
                return None
            page_nodes = connection.get("nodes")
            page_info = connection.get("pageInfo")
            if (
                not isinstance(page_nodes, list)
                or any(not isinstance(item, dict) for item in page_nodes)
                or not isinstance(page_info, dict)
            ):
                errors.append("merge_guard_codex_threads_shape_invalid")
                return None
            for item in page_nodes:
                thread_id = item.get("id")
                if not isinstance(thread_id, str) or not thread_id:
                    errors.append("merge_guard_codex_thread_id_invalid")
                    return None
                if thread_id in seen_ids:
                    errors.append("merge_guard_codex_threads_duplicate")
                    return None
                seen_ids.add(thread_id)
                nodes.append(dict(item))
                if len(nodes) > _CODEX_THREAD_MAX_ITEMS:
                    errors.append("merge_guard_codex_threads_truncated")
                    return None
            pages += 1
            has_next = page_info.get("hasNextPage")
            if has_next is False:
                break
            if has_next is not True:
                errors.append("merge_guard_codex_threads_shape_invalid")
                return None
            cursor = page_info.get("endCursor")
            if (
                not isinstance(cursor, str)
                or not cursor
                or cursor in seen_cursors
            ):
                errors.append("merge_guard_codex_threads_cursor_invalid")
                return None
            seen_cursors.add(cursor)
            after = cursor

        assert first_payload is not None
        first_payload["data"]["repository"]["pullRequest"]["reviewThreads"] = {
            "nodes": nodes,
            "pageInfo": {
                "hasNextPage": False,
                "pages_loaded": pages,
            },
        }
        return first_payload

    def _review_thread_sets(
        self,
        threads_payload: Any,
        *,
        head_sha: str,
        errors: list[str],
    ) -> dict[str, Any]:
        trusted_thread_ids: list[str] = []
        unresolved_trusted_thread_ids: list[str] = []
        codex_current_thread_ids: list[str] = []
        unresolved_codex_current_thread_ids: list[str] = []
        trusted_actors: set[str] = set()
        trusted_comments: list[dict[str, Any]] = []
        trusted_reviews: list[dict[str, Any]] = []
        outstanding_review_ids: list[int] = []
        if not isinstance(threads_payload, dict):
            errors.append("merge_guard_review_findings_payload_invalid")
            return {
                "trusted_thread_ids": [],
                "unresolved_trusted_thread_ids": [],
                "codex_current_thread_ids": [],
                "unresolved_codex_current_thread_ids": [],
                "trusted_actors": [],
                "trusted_comments": [],
                "trusted_reviews": [],
                "outstanding_review_ids": [],
            }
        try:
            pull_request = threads_payload["data"]["repository"]["pullRequest"]
        except (KeyError, TypeError):
            pull_request = None
        if not isinstance(pull_request, dict):
            errors.append("merge_guard_review_findings_pull_request_shape_invalid")
            return {
                "trusted_thread_ids": [],
                "unresolved_trusted_thread_ids": [],
                "codex_current_thread_ids": [],
                "unresolved_codex_current_thread_ids": [],
                "trusted_actors": [],
                "trusted_comments": [],
                "trusted_reviews": [],
                "outstanding_review_ids": [],
            }

        reviews_connection = pull_request.get("reviews")
        if not isinstance(reviews_connection, dict):
            errors.append("merge_guard_review_findings_reviews_shape_invalid")
        else:
            review_page = reviews_connection.get("pageInfo")
            review_nodes = reviews_connection.get("nodes")
            if (
                not isinstance(review_page, dict)
                or review_page.get("hasPreviousPage") is not False
            ):
                errors.append("merge_guard_review_findings_reviews_truncated")
            if not isinstance(review_nodes, list):
                errors.append("merge_guard_review_findings_reviews_nodes_invalid")
            else:
                for item in review_nodes:
                    if not isinstance(item, dict):
                        errors.append("merge_guard_review_finding_review_invalid")
                        continue
                    actor = _github_actor(item.get("author"))
                    if actor not in _TRUSTED_REVIEW_FINDING_ACTORS:
                        continue
                    state = str(item.get("state") or "").upper()
                    if state not in {"CHANGES_REQUESTED", "APPROVED"}:
                        continue
                    review_id = item.get("databaseId")
                    submitted = _github_datetime(item.get("submittedAt"))
                    commit = item.get("commit")
                    commit_sha = commit.get("oid") if isinstance(commit, dict) else None
                    if (
                        isinstance(review_id, bool)
                        or not isinstance(review_id, int)
                        or review_id <= 0
                    ):
                        errors.append("merge_guard_review_finding_review_id_invalid")
                        continue
                    if submitted is None:
                        if state == "CHANGES_REQUESTED":
                            errors.append(
                                "merge_guard_review_finding_review_time_invalid"
                            )
                        continue
                    trusted_actors.add(actor)
                    trusted_reviews.append(
                        {
                            "id": review_id,
                            "actor": actor,
                            "actor_key": actor.removesuffix("[bot]"),
                            "state": state,
                            "submitted": submitted,
                            "commit_sha": commit_sha,
                        }
                    )
        trusted_reviews.sort(key=lambda item: (item["submitted"], item["id"]))
        reviews_by_actor: dict[str, list[dict[str, Any]]] = {}
        for item in trusted_reviews:
            reviews_by_actor.setdefault(str(item["actor_key"]), []).append(item)
        for actor_reviews in reviews_by_actor.values():
            blockers = [
                item for item in actor_reviews if item["state"] == "CHANGES_REQUESTED"
            ]
            if not blockers:
                continue
            latest_blocker = blockers[-1]
            if not any(
                item["state"] == "APPROVED"
                and item.get("commit_sha") == head_sha
                and (item["submitted"], item["id"])
                > (latest_blocker["submitted"], latest_blocker["id"])
                for item in actor_reviews
            ):
                outstanding_review_ids.append(int(latest_blocker["id"]))

        connection = pull_request.get("reviewThreads")
        if not isinstance(connection, dict):
            errors.append("merge_guard_codex_threads_shape_invalid")
        else:
            page_info = connection.get("pageInfo")
            nodes = connection.get("nodes")
            if not isinstance(page_info, dict) or page_info.get("hasNextPage") is not False:
                errors.append("merge_guard_codex_threads_truncated")
            if not isinstance(nodes, list):
                errors.append("merge_guard_codex_threads_nodes_invalid")
            else:
                for thread in nodes:
                    if not isinstance(thread, dict):
                        errors.append("merge_guard_codex_thread_invalid")
                        continue
                    thread_id = thread.get("id")
                    comments = thread.get("comments")
                    if not isinstance(thread_id, str) or not thread_id:
                        errors.append("merge_guard_codex_thread_id_invalid")
                        continue
                    if not isinstance(comments, dict):
                        errors.append("merge_guard_codex_thread_comments_invalid")
                        continue
                    page = comments.get("pageInfo")
                    comment_nodes = comments.get("nodes")
                    if not isinstance(page, dict) or page.get("hasNextPage") is not False:
                        errors.append(
                            f"merge_guard_codex_thread_comments_truncated:{thread_id}"
                        )
                        continue
                    if not isinstance(comment_nodes, list) or not comment_nodes:
                        errors.append(
                            f"merge_guard_codex_thread_comments_invalid:{thread_id}"
                        )
                        continue
                    root = comment_nodes[0]
                    trusted_root = False
                    if isinstance(root, dict):
                        root_actor = _github_actor(root.get("author"))
                        trusted_root = root_actor in _TRUSTED_REVIEW_FINDING_ACTORS
                        if trusted_root:
                            trusted_actors.add(root_actor)
                    if trusted_root:
                        trusted_thread_ids.append(thread_id)
                        unresolved = thread.get("isResolved") is not True
                        if unresolved:
                            unresolved_trusted_thread_ids.append(thread_id)
                        root_id = root.get("databaseId") if isinstance(root, dict) else None
                        root_created = (
                            _github_datetime(root.get("createdAt"))
                            if isinstance(root, dict)
                            else None
                        )
                        root_commit = root.get("commit") if isinstance(root, dict) else None
                        root_commit_sha = (
                            root_commit.get("oid")
                            if isinstance(root_commit, dict)
                            else None
                        )
                        if (
                            isinstance(root_id, int)
                            and not isinstance(root_id, bool)
                            and root_id > 0
                            and root_created is not None
                        ):
                            trusted_comments.append(
                                {
                                    "thread_id": thread_id,
                                    "comment_id": root_id,
                                    "actor": _github_actor(root.get("author")),
                                    "commit_sha": root_commit_sha,
                                }
                            )
                        elif unresolved:
                            if (
                                isinstance(root_id, bool)
                                or not isinstance(root_id, int)
                                or root_id <= 0
                            ):
                                errors.append(
                                    f"merge_guard_review_finding_comment_id_invalid:{thread_id}"
                                )
                            if root_created is None:
                                errors.append(
                                    f"merge_guard_review_finding_created_at_invalid:{thread_id}"
                                )
                    codex_current_match = False
                    for comment in comment_nodes:
                        if not isinstance(comment, dict):
                            continue
                        actor = _github_actor(comment.get("author"))
                        commit = comment.get("commit")
                        commit_sha = commit.get("oid") if isinstance(commit, dict) else None
                        created = _github_datetime(comment.get("createdAt"))
                        if (
                            actor in _CODEX_REVIEW_ACTORS
                            and commit_sha == head_sha
                            and created is not None
                        ):
                            codex_current_match = True
                    if codex_current_match:
                        codex_current_thread_ids.append(thread_id)
                        if thread.get("isResolved") is not True:
                            unresolved_codex_current_thread_ids.append(thread_id)
        trusted_comments.sort(
            key=lambda item: (item["thread_id"], item["comment_id"], item["actor"])
        )
        trusted_review_receipts = [
            {
                "id": item["id"],
                "actor": item["actor"],
                "state": item["state"],
                "submitted_at": item["submitted"].isoformat(),
                "commit_sha": item["commit_sha"],
            }
            for item in trusted_reviews
        ]
        return {
            "trusted_thread_ids": sorted(set(trusted_thread_ids)),
            "unresolved_trusted_thread_ids": sorted(
                set(unresolved_trusted_thread_ids)
            ),
            "codex_current_thread_ids": sorted(set(codex_current_thread_ids)),
            "unresolved_codex_current_thread_ids": sorted(
                set(unresolved_codex_current_thread_ids)
            ),
            "trusted_actors": sorted(trusted_actors),
            "trusted_comments": trusted_comments,
            "trusted_reviews": trusted_review_receipts,
            "outstanding_review_ids": sorted(set(outstanding_review_ids)),
        }

    def _query_review_thread_sets(
        self,
        bindings: dict[str, Any],
        *,
        observations: list[dict[str, Any]],
        errors: list[str],
    ) -> dict[str, Any]:
        repository = str(bindings.get("repository", "")).lower()
        pr_number = int(bindings.get("pull_request", 0))
        head_sha = str(bindings.get("head_sha", ""))
        owner, separator, name = repository.partition("/")
        if not owner or separator != "/" or not name:
            errors.append("merge_guard_review_findings_repository_invalid")
            return self._review_thread_sets(None, head_sha=head_sha, errors=errors)
        threads_payload = self._codex_paginated_review_threads(
            owner=owner,
            name=name,
            pr_number=pr_number,
            observations=observations,
            errors=errors,
        )
        review_items = self._codex_bounded_pages(
            [
                "api",
                "--paginate",
                "--slurp",
                f"repos/{repository}/pulls/{pr_number}/reviews?per_page=100",
            ],
            label="finding_reviews",
            observations=observations,
            errors=errors,
            max_pages=_CODEX_REVIEW_MAX_PAGES,
            max_items=_CODEX_REVIEW_MAX_ITEMS,
        )
        if isinstance(threads_payload, dict) and review_items is not None:
            normalized_payload = json.loads(json.dumps(threads_payload))
            try:
                pull_request = normalized_payload["data"]["repository"]["pullRequest"]
            except (KeyError, TypeError):
                pull_request = None
            if isinstance(pull_request, dict):
                pull_request["reviews"] = {
                    "nodes": [
                        {
                            "databaseId": item.get("id"),
                            "state": item.get("state"),
                            "submittedAt": item.get("submitted_at"),
                            "author": item.get("user"),
                            "commit": {"oid": item.get("commit_id")},
                        }
                        for item in review_items
                    ],
                    "pageInfo": {
                        "hasPreviousPage": False,
                        "pages_loaded": max(
                            1,
                            (len(review_items) + 99) // 100,
                        ),
                    },
                }
                threads_payload = normalized_payload
        return self._review_thread_sets(
            threads_payload,
            head_sha=head_sha,
            errors=errors,
        )

    def _apply_existing_review_finding_debt(
        self,
        receipt: dict[str, Any],
        thread_sets: dict[str, Any],
        errors: list[str],
    ) -> None:
        trusted_thread_ids = list(thread_sets["trusted_thread_ids"])
        unresolved = list(thread_sets["unresolved_trusted_thread_ids"])
        trusted_comments = list(thread_sets["trusted_comments"])
        trusted_reviews = list(thread_sets["trusted_reviews"])
        outstanding_review_ids = list(thread_sets["outstanding_review_ids"])
        blocked = bool(unresolved or outstanding_review_ids)
        receipt["existing_review_findings"] = {
            "trusted_actors": list(thread_sets["trusted_actors"]),
            "thread_count": len(trusted_thread_ids),
            "thread_ids_sha256": _sha256_json(trusted_thread_ids),
            "comment_count": len(trusted_comments),
            "comments_sha256": _sha256_json(trusted_comments),
            "unresolved_thread_count": len(unresolved),
            "unresolved_thread_ids_sha256": _sha256_json(unresolved),
            "review_count": len(trusted_reviews),
            "reviews_sha256": _sha256_json(trusted_reviews),
            "outstanding_review_count": len(outstanding_review_ids),
            "outstanding_review_ids_sha256": _sha256_json(
                outstanding_review_ids
            ),
            "status": "blocked" if blocked else "clear",
        }
        if unresolved:
            errors.append("merge_guard_review_findings_unresolved_threads_present")
        if outstanding_review_ids:
            errors.append("merge_guard_review_findings_changes_requested_present")

    def _revalidate_codex_review(
        self,
        bindings: dict[str, Any],
        *,
        phase: str,
    ) -> list[str]:
        errors: list[str] = []
        observations: list[dict[str, Any]] = []
        review_evidence = self.parameters.get("review_evidence")
        review_tier = (
            review_evidence.get("review_tier")
            if isinstance(review_evidence, dict)
            else None
        )
        explicit_required = self.parameters.get("codex_review_required")
        policy_required = (
            isinstance(review_evidence, dict)
            and review_evidence.get("external_review_required") is True
        )
        required = policy_required or explicit_required is True
        evidence = self.parameters.get("codex_review_evidence")
        exception = self.parameters.get("codex_review_exception")
        receipt_key = f"{phase}_codex_review_revalidation"
        receipt: dict[str, Any] = {
            "required": required,
            "review_tier": review_tier,
            "external_review_required": policy_required,
            "explicitly_required": explicit_required is True,
            "evidence_sha256": (
                _sha256_json(evidence) if isinstance(evidence, dict) else None
            ),
            "exception_sha256": (
                _sha256_json(exception) if isinstance(exception, dict) else None
            ),
            "observations": observations,
            "errors": errors,
        }
        self.receipt[receipt_key] = receipt
        if explicit_required is not None and not isinstance(explicit_required, bool):
            errors.append("merge_guard_codex_required_invalid")
            receipt["status"] = "blocked"
            return errors
        if evidence is not None and exception is not None:
            errors.append("merge_guard_codex_evidence_exception_ambiguous")
            receipt["status"] = "blocked"
            return errors
        if not required and exception is None:
            thread_sets = self._query_review_thread_sets(
                bindings,
                observations=observations,
                errors=errors,
            )
            self._apply_existing_review_finding_debt(receipt, thread_sets, errors)
            diagnostic_present = evidence is not None
            receipt["status"] = "blocked" if errors else "not_required"
            receipt["diagnostic_evidence_present"] = diagnostic_present
            receipt["diagnostic_evidence_ignored_for_authority"] = diagnostic_present
            return errors
        if exception is not None:
            thread_sets = self._query_review_thread_sets(
                bindings,
                observations=observations,
                errors=errors,
            )
            self._apply_existing_review_finding_debt(receipt, thread_sets, errors)
            if not isinstance(exception, dict):
                errors.append("merge_guard_codex_exception_malformed")
            else:
                expires_at = _github_datetime(exception.get("expires_at"))
                if expires_at is None:
                    errors.append("merge_guard_codex_exception_expiry_invalid")
                elif expires_at <= datetime.now(timezone.utc):
                    errors.append("merge_guard_codex_exception_expired")
                if exception.get("head_sha") != bindings.get("head_sha"):
                    errors.append("merge_guard_codex_exception_head_drift")
                if exception.get("base_sha") != bindings.get("base_sha"):
                    errors.append("merge_guard_codex_exception_base_drift")
                if exception.get("diff_sha256") != bindings.get("diff_sha256"):
                    errors.append("merge_guard_codex_exception_diff_drift")
                if str(exception.get("repo", "")).lower() != str(
                    bindings.get("repository", "")
                ).lower():
                    errors.append("merge_guard_codex_exception_repo_drift")
                if exception.get("pr") != bindings.get("pull_request"):
                    errors.append("merge_guard_codex_exception_pr_drift")
            receipt["status"] = "blocked" if errors else "exception_current"
            return errors
        if evidence is None:
            errors.append("merge_guard_codex_evidence_missing")
            receipt["status"] = "blocked"
            return errors
        if not isinstance(evidence, dict):
            errors.append("merge_guard_codex_evidence_malformed")
            receipt["status"] = "blocked"
            return errors

        repository = str(bindings.get("repository", "")).lower()
        pr_number = int(bindings.get("pull_request", 0))
        head_sha = str(bindings.get("head_sha", ""))
        diff_sha256 = str(bindings.get("diff_sha256", ""))
        base_sha = str(bindings.get("base_sha", ""))
        if str(evidence.get("repo", "")).lower() != repository:
            errors.append("merge_guard_codex_evidence_repo_drift")
        if evidence.get("pr") != pr_number:
            errors.append("merge_guard_codex_evidence_pr_drift")
        if evidence.get("head_sha") != head_sha:
            errors.append("merge_guard_codex_evidence_head_drift")
        if evidence.get("diff_sha256") != diff_sha256:
            errors.append("merge_guard_codex_evidence_diff_drift")
        if evidence.get("base_sha") != base_sha:
            errors.append("merge_guard_codex_evidence_base_drift")
        request_core = {
            "schema_version": 1,
            "kind": "grabowski_codex_review_request",
            "repo": repository,
            "pr": pr_number,
            "head_sha": head_sha,
            "base_sha": base_sha,
            "diff_sha256": diff_sha256,
        }
        expected_marker = {
            **request_core,
            "request_id": _sha256_json(request_core)[:32],
        }
        request = evidence.get("request")
        completion = evidence.get("completion")
        if not isinstance(request, dict) or not isinstance(completion, dict):
            errors.append("merge_guard_codex_evidence_shape_invalid")
            receipt["status"] = "blocked"
            return errors
        request_comment_id = request.get("comment_id")
        if (
            isinstance(request_comment_id, bool)
            or not isinstance(request_comment_id, int)
            or request_comment_id <= 0
        ):
            errors.append("merge_guard_codex_request_comment_id_invalid")
            receipt["status"] = "blocked"
            return errors

        request_payload = self._codex_api_json(
            [
                "api",
                f"repos/{repository}/issues/comments/{request_comment_id}",
            ],
            label="request_comment",
            observations=observations,
            errors=errors,
        )
        request_time: datetime | None = None
        if isinstance(request_payload, dict):
            request_body = request_payload.get("body")
            live_request_actor = _github_actor(request_payload.get("user"))
            live_association = request_payload.get("author_association")
            request_time = _github_datetime(request_payload.get("created_at"))
            if not isinstance(request_body, str):
                errors.append("merge_guard_codex_request_body_missing")
            else:
                if hashlib.sha256(request_body.encode("utf-8")).hexdigest() != request.get(
                    "body_sha256"
                ):
                    errors.append("merge_guard_codex_request_body_drift")
                marker = _CODEX_REQUEST_RE.search(request_body)
                marker_payload: Any = None
                if marker is not None:
                    try:
                        marker_payload = json.loads(marker.group(1))
                    except json.JSONDecodeError:
                        marker_payload = None
                if marker_payload != expected_marker:
                    errors.append("merge_guard_codex_request_marker_drift")
                if request.get("request_id") != expected_marker["request_id"]:
                    errors.append("merge_guard_codex_request_id_drift")
            if live_request_actor != str(request.get("actor", "")).lower():
                errors.append("merge_guard_codex_request_actor_drift")
            if (
                live_association not in _CODEX_REQUEST_ASSOCIATIONS
                and live_request_actor != "github-actions[bot]"
            ):
                errors.append("merge_guard_codex_request_actor_untrusted")
            expected_request_time = _github_datetime(request.get("created_at"))
            if (
                request_time is None
                or expected_request_time is None
                or request_time != expected_request_time
            ):
                errors.append("merge_guard_codex_request_time_drift")
        else:
            errors.append("merge_guard_codex_request_comment_missing")

        request_comments = self._codex_single_page(
            [
                "api",
                "--paginate",
                "--slurp",
                f"repos/{repository}/issues/{pr_number}/comments?per_page=100",
            ],
            label="request_comments",
            observations=observations,
            errors=errors,
        )
        canonical_requests: list[dict[str, Any]] = []
        if request_comments is not None:
            for item in request_comments:
                body = item.get("body")
                actor = _github_actor(item.get("user"))
                association = item.get("author_association")
                created = _github_datetime(item.get("created_at"))
                comment_id = item.get("id")
                if (
                    not isinstance(body, str)
                    or created is None
                    or isinstance(comment_id, bool)
                    or not isinstance(comment_id, int)
                    or (
                        association not in _CODEX_REQUEST_ASSOCIATIONS
                        and actor != "github-actions[bot]"
                    )
                ):
                    continue
                marker = _CODEX_REQUEST_RE.search(body)
                marker_payload: Any = None
                if marker is not None:
                    try:
                        marker_payload = json.loads(marker.group(1))
                    except json.JSONDecodeError:
                        marker_payload = None
                if marker_payload == expected_marker:
                    canonical_requests.append(
                        {
                            "id": comment_id,
                            "created": created,
                            "actor": actor,
                        }
                    )
        canonical_requests.sort(key=lambda item: (item["created"], item["id"]))
        if not canonical_requests:
            errors.append("merge_guard_codex_canonical_request_missing")
        else:
            earliest_request = canonical_requests[0]
            if earliest_request["id"] != request_comment_id:
                errors.append("merge_guard_codex_request_not_earliest_canonical")
            if request_time is None or earliest_request["created"] != request_time:
                errors.append("merge_guard_codex_canonical_request_time_drift")
        receipt["canonical_request_count"] = len(canonical_requests)
        receipt["canonical_request_ids_sha256"] = _sha256_json(
            [item["id"] for item in canonical_requests]
        )


        review_items = self._codex_bounded_pages(
            [
                "api",
                "--paginate",
                "--slurp",
                f"repos/{repository}/pulls/{pr_number}/reviews?per_page=100",
            ],
            label="reviews",
            observations=observations,
            errors=errors,
            max_pages=_CODEX_REVIEW_MAX_PAGES,
            max_items=_CODEX_REVIEW_MAX_ITEMS,
        )
        live_reviews: list[dict[str, Any]] = []
        if review_items is not None:
            for item in review_items:
                actor = _github_actor(item.get("user"))
                state = str(item.get("state") or "").upper()
                submitted = _github_datetime(item.get("submitted_at"))
                review_id = item.get("id")
                if (
                    actor not in _CODEX_REVIEW_ACTORS
                    or item.get("commit_id") != head_sha
                    or isinstance(review_id, bool)
                    or not isinstance(review_id, int)
                ):
                    continue
                if state == "PENDING":
                    live_reviews.append(
                        {
                            "id": review_id,
                            "state": state,
                            "submitted": None,
                        }
                    )
                    continue
                if submitted is None or request_time is None:
                    continue
                live_reviews.append(
                    {
                        "id": review_id,
                        "state": state,
                        "submitted": submitted,
                    }
                )
        minimum_time = datetime.min.replace(tzinfo=timezone.utc)
        live_reviews.sort(
            key=lambda item: (
                item["submitted"] if isinstance(item["submitted"], datetime) else minimum_time,
                item["id"],
            )
        )
        pending_reviews = [
            item for item in live_reviews if item["state"] == "PENDING"
        ]
        if pending_reviews:
            errors.append("merge_guard_codex_outstanding_pending_review")
        blockers = [
            item for item in live_reviews if item["state"] == "CHANGES_REQUESTED"
        ]
        if blockers:
            latest_blocker = blockers[-1]
            superseding_approval = any(
                item["state"] == "APPROVED"
                and isinstance(item["submitted"], datetime)
                and isinstance(latest_blocker["submitted"], datetime)
                and (item["submitted"], item["id"])
                > (latest_blocker["submitted"], latest_blocker["id"])
                for item in live_reviews
            )
            if not superseding_approval:
                errors.append("merge_guard_codex_outstanding_blocking_review")
        receipt["current_head_review_count"] = len(live_reviews)
        receipt["current_head_review_set_sha256"] = _sha256_json(
            [
                {
                    "id": item["id"],
                    "state": item["state"],
                    "submitted_at": (
                        item["submitted"].isoformat()
                        if isinstance(item["submitted"], datetime)
                        else None
                    ),
                }
                for item in live_reviews
            ]
        )

        mode = completion.get("mode")
        completion_time: datetime | None = None
        if mode == "review":
            review_id = completion.get("review_id")
            if review_id not in {item["id"] for item in live_reviews}:
                errors.append("merge_guard_codex_completion_review_not_in_live_set")
            if (
                isinstance(review_id, bool)
                or not isinstance(review_id, int)
                or review_id <= 0
            ):
                errors.append("merge_guard_codex_review_id_invalid")
            else:
                review_payload = self._codex_api_json(
                    [
                        "api",
                        f"repos/{repository}/pulls/{pr_number}/reviews/{review_id}",
                    ],
                    label="review",
                    observations=observations,
                    errors=errors,
                )
                if isinstance(review_payload, dict):
                    actor = _github_actor(review_payload.get("user"))
                    state = str(review_payload.get("state") or "").upper()
                    body = str(review_payload.get("body") or "")
                    completion_time = _github_datetime(
                        review_payload.get("submitted_at")
                    )
                    if actor not in _CODEX_REVIEW_ACTORS:
                        errors.append("merge_guard_codex_review_actor_untrusted")
                    if _github_actor_identity(actor) != _github_actor_identity(
                        completion.get("actor")
                    ):
                        errors.append("merge_guard_codex_review_actor_drift")
                    if state not in {"APPROVED", "COMMENTED"}:
                        errors.append("merge_guard_codex_review_state_blocking")
                    if state != completion.get("state"):
                        errors.append("merge_guard_codex_review_state_drift")
                    if review_payload.get("commit_id") != head_sha:
                        errors.append("merge_guard_codex_review_head_drift")
                    if hashlib.sha256(body.encode("utf-8")).hexdigest() != completion.get(
                        "body_sha256"
                    ):
                        errors.append("merge_guard_codex_review_body_drift")
                else:
                    errors.append("merge_guard_codex_review_missing")
        elif mode == "clean_comment":
            comment_id = completion.get("comment_id")
            if (
                isinstance(comment_id, bool)
                or not isinstance(comment_id, int)
                or comment_id <= 0
            ):
                errors.append("merge_guard_codex_clean_comment_id_invalid")
            else:
                matching_comments = [
                    item
                    for item in (request_comments or [])
                    if item.get("id") == comment_id
                ]
                if len(matching_comments) != 1:
                    errors.append("merge_guard_codex_clean_comment_missing_or_ambiguous")
                else:
                    live_comment = matching_comments[0]
                    actor = _github_actor(live_comment.get("user"))
                    body = live_comment.get("body")
                    completion_time = _github_datetime(live_comment.get("created_at"))
                    if actor not in _CODEX_REVIEW_ACTORS:
                        errors.append("merge_guard_codex_clean_comment_actor_untrusted")
                    if _github_actor_identity(actor) != _github_actor_identity(
                        completion.get("actor")
                    ):
                        errors.append("merge_guard_codex_clean_comment_actor_drift")
                    if not isinstance(body, str):
                        errors.append("merge_guard_codex_clean_comment_body_missing")
                    else:
                        normalized_body = _normalize_codex_comment_body(body)
                        # Mirror settlement: strip the one exact versioned
                        # receipt marker only after actor checks; the full
                        # clean body and reviewed-head prefix stay authoritative.
                        normalized_body = normalized_body.removeprefix(
                            _CODEX_CLEAN_RECEIPT_MARKER
                        )
                        match = _CODEX_CLEAN_RESULT_RE.fullmatch(normalized_body)
                        if match is None:
                            errors.append("merge_guard_codex_clean_comment_shape_invalid")
                        else:
                            reviewed_prefix = match.group(1)
                            if not head_sha.startswith(reviewed_prefix):
                                errors.append("merge_guard_codex_clean_comment_head_drift")
                            if reviewed_prefix != completion.get(
                                "reviewed_commit_prefix"
                            ):
                                errors.append(
                                    "merge_guard_codex_clean_comment_prefix_drift"
                                )
                        if hashlib.sha256(body.encode("utf-8")).hexdigest() != completion.get(
                            "body_sha256"
                        ):
                            errors.append("merge_guard_codex_clean_comment_body_drift")
                    if completion.get("state") != "CLEAN":
                        errors.append("merge_guard_codex_clean_comment_state_drift")
                    if (
                        request_time is not None
                        and completion_time is not None
                        and completion_time < request_time
                    ):
                        errors.append("merge_guard_codex_clean_comment_predates_request")
                    expected_url = completion.get("url")
                    if (
                        isinstance(expected_url, str)
                        and expected_url
                        and live_comment.get("html_url") != expected_url
                    ):
                        errors.append("merge_guard_codex_clean_comment_url_drift")
        elif mode == "unavailable_comment":
            errors.append("merge_guard_codex_unavailable_comment_unbound")
        elif mode == "reaction":
            reaction_comment_id = completion.get("comment_id")
            reacted_request_time: datetime | None = None
            if (
                isinstance(reaction_comment_id, bool)
                or not isinstance(reaction_comment_id, int)
                or reaction_comment_id <= 0
            ):
                errors.append("merge_guard_codex_reaction_comment_id_invalid")
                reactions: list[dict[str, Any]] = []
            else:
                reacted_requests = [
                    item
                    for item in canonical_requests
                    if item["id"] == reaction_comment_id
                ]
                if len(reacted_requests) != 1:
                    errors.append(
                        "merge_guard_codex_reaction_request_missing_or_ambiguous"
                    )
                    reactions = []
                else:
                    reacted_request_time = reacted_requests[0]["created"]
                    bounded_reactions = self._codex_single_page(
                        [
                            "api",
                            "--paginate",
                            "--slurp",
                            (
                                f"repos/{repository}/issues/comments/"
                                f"{reaction_comment_id}/reactions?per_page=100"
                            ),
                        ],
                        label="reactions",
                        observations=observations,
                        errors=errors,
                    )
                    reactions = bounded_reactions or []
            matching_reactions: list[dict[str, Any]] = []
            for reaction in reactions:
                actor = _github_actor(reaction.get("user"))
                created = _github_datetime(reaction.get("created_at"))
                if (
                    actor in _CODEX_REVIEW_ACTORS
                    and reaction.get("content") == "+1"
                    and created is not None
                    and reacted_request_time is not None
                    and created >= reacted_request_time
                ):
                    matching_reactions.append(
                        {**reaction, "_actor": actor, "_created": created}
                    )
            expected_completion_time = _github_datetime(completion.get("submitted_at"))
            matching = [
                item
                for item in matching_reactions
                if item["_actor"] == str(completion.get("actor", "")).lower()
                and item["_created"] == expected_completion_time
            ]
            if not matching:
                errors.append("merge_guard_codex_reaction_missing_or_drifted")
            else:
                completion_time = matching[-1]["_created"]
            if completion.get("state") != "THUMBS_UP":
                errors.append("merge_guard_codex_reaction_state_drift")
            if completion.get("body_sha256") != hashlib.sha256(
                b"THUMBS_UP"
            ).hexdigest():
                errors.append("merge_guard_codex_reaction_body_drift")
        else:
            errors.append("merge_guard_codex_completion_mode_invalid")
        expected_completion_time = _github_datetime(completion.get("submitted_at"))
        if (
            completion_time is None
            or expected_completion_time is None
            or completion_time != expected_completion_time
        ):
            errors.append("merge_guard_codex_completion_time_drift")
        if (
            request_time is not None
            and completion_time is not None
            and completion_time < request_time
        ):
            errors.append("merge_guard_codex_completion_predates_request")

        thread_sets = self._query_review_thread_sets(
            bindings,
            observations=observations,
            errors=errors,
        )
        self._apply_existing_review_finding_debt(receipt, thread_sets, errors)
        thread_ids = list(thread_sets["codex_current_thread_ids"])
        unresolved_thread_ids = list(
            thread_sets["unresolved_codex_current_thread_ids"]
        )
        expected_thread_ids = evidence.get("thread_ids")
        if thread_ids != expected_thread_ids:
            errors.append("merge_guard_codex_thread_set_drift")
        if _sha256_json(thread_ids) != evidence.get("thread_ids_sha256"):
            errors.append("merge_guard_codex_thread_digest_drift")
        if unresolved_thread_ids:
            errors.append("merge_guard_codex_unresolved_threads_present")
        if evidence.get("unresolved_thread_ids") != []:
            errors.append("merge_guard_codex_evidence_claims_unresolved_threads")
        receipt.update(
            {
                "status": "blocked" if errors else "settled",
                "request_comment_id": request_comment_id,
                "completion_mode": mode,
                "completion_id": completion.get("review_id"),
                "completion_comment_id": completion.get("comment_id"),
                "review_performed": True,
                "settlement_reason": completion.get("reason"),
                "thread_count": len(thread_ids),
                "thread_ids_sha256": _sha256_json(thread_ids),
                "unresolved_thread_count": len(unresolved_thread_ids),
                "unresolved_thread_ids_sha256": _sha256_json(
                    unresolved_thread_ids
                ),
                "binding_sha256": _sha256_json(
                    {
                        "repository": repository,
                        "pull_request": pr_number,
                        "head_sha": head_sha,
                        "base_sha": base_sha,
                        "diff_sha256": diff_sha256,
                        "request_comment_id": request_comment_id,
                        "completion_mode": mode,
                        "completion_id": completion.get("review_id"),
                        "completion_comment_id": completion.get("comment_id"),
                        "review_performed": True,
                        "settlement_reason": completion.get("reason"),
                        "thread_ids": thread_ids,
                        "unresolved_thread_ids": unresolved_thread_ids,
                    }
                ),
            }
        )
        return errors

    def _static_binding_errors(self) -> list[str]:
        expected_head = str(self.parameters.get("expected_head", ""))
        expected_base_sha = str(self.parameters.get("expected_base_sha", ""))
        expected_diff = str(self.parameters.get("diff_sha256", ""))
        errors: list[str] = []
        if self.repository_binding_error is not None:
            errors.append("merge_guard_local_repository_binding_invalid")
        if self.server_actor_identity_error:
            errors.append("merge_guard_server_actor_identity_invalid")
        if self.server_task_lease_delegation_error:
            errors.append("merge_guard_server_task_lease_delegation_invalid")
        if self.server_operator_lease_delegation_error:
            errors.append("merge_guard_server_operator_lease_delegation_invalid")
        if self.server_bureau_run_lease_delegation_error:
            errors.append("merge_guard_server_bureau_run_lease_delegation_invalid")
        if (
            _TASK_OWNER_RE.fullmatch(self.requested_lease_owner_id) is not None
            and self.server_task_lease_delegation is None
        ):
            errors.append("merge_guard_server_task_lease_delegation_required")
        if (
            _DIRECT_OPERATOR_OWNER_RE.fullmatch(self.requested_lease_owner_id)
            is not None
            and self.server_operator_lease_delegation is None
        ):
            errors.append("merge_guard_server_operator_lease_delegation_required")
        if (
            _BUREAU_RUN_OWNER_RE.fullmatch(self.requested_lease_owner_id) is not None
            and self.server_bureau_run_lease_delegation is None
        ):
            errors.append("merge_guard_server_bureau_run_lease_delegation_required")
        if _OWNER_RE.fullmatch(self.lease_owner_id) is None:
            errors.append("merge_guard_lease_owner_invalid")
        if _SHA40_RE.fullmatch(expected_head) is None:
            errors.append("merge_guard_expected_head_invalid")
        if _SHA40_RE.fullmatch(expected_base_sha) is None:
            errors.append("merge_guard_expected_base_sha_invalid")
        if _SHA256_RE.fullmatch(expected_diff) is None:
            errors.append("merge_guard_expected_diff_sha256_invalid")
        replay_fields = sorted(_MERGE_GUARD_REPLAY_PARAMETERS.intersection(self.parameters))
        if replay_fields:
            errors.append("merge_guard_cached_snapshot_input_forbidden:" + ",".join(replay_fields))
        return errors

    def _live_bindings(self) -> tuple[dict[str, Any] | None, list[str]]:
        target = self.action["target"]
        repo_slug = str(target["repo"])
        pr_number = int(target["pr"])
        expected_base = str(target["base"])
        expected_head = str(self.parameters.get("expected_head", ""))
        expected_base_sha = str(self.parameters.get("expected_base_sha", ""))
        expected_diff = str(self.parameters.get("diff_sha256", ""))
        errors = list(self.static_errors)
        if errors:
            return None, errors
        view_args = [
            "pr",
            "view",
            str(pr_number),
            "--repo",
            repo_slug,
            "--json",
            "number,state,headRefName,headRefOid,baseRefName,baseRefOid,isCrossRepository,isDraft,mergeable,mergeStateStatus,changedFiles,files",
        ]
        try:
            view_raw = self.github_runner(self.repo_path, view_args)
        except Exception as exc:
            errors.append(f"merge_guard_live_view_exception:{type(exc).__name__}")
            return None, errors
        view_info = _merge_guard_result_info(view_raw)
        self.receipt["live_view"] = {
            "command": ["gh", *view_args],
            "returncode": view_info["returncode"],
            "stdout_sha256": hashlib.sha256(view_info["stdout"].encode()).hexdigest(),
            "stderr_sha256": hashlib.sha256(view_info["stderr"].encode()).hexdigest(),
        }
        if view_info["returncode"] != 0:
            errors.append("merge_guard_live_view_failed")
            return None, errors
        try:
            viewed = json.loads(view_info["stdout"])
        except json.JSONDecodeError:
            errors.append("merge_guard_live_view_invalid_json")
            return None, errors
        if not isinstance(viewed, dict):
            errors.append("merge_guard_live_view_not_object")
            return None, errors
        base_sha = viewed.get("baseRefOid")
        if not isinstance(base_sha, str) or _SHA40_RE.fullmatch(base_sha) is None:
            errors.append("merge_guard_base_sha_missing_or_invalid")
        elif base_sha != expected_base_sha:
            errors.append("merge_guard_base_sha_drift")
        if viewed.get("number") != pr_number:
            errors.append("merge_guard_pr_number_drift")
        if viewed.get("state") != "OPEN":
            errors.append("merge_guard_pr_not_open")
        if viewed.get("isDraft") is not False:
            errors.append("merge_guard_pr_draft_state_not_confirmed")
        head_branch = viewed.get("headRefName")
        if (
            not isinstance(head_branch, str)
            or not head_branch
            or "\x00" in head_branch
            or len(head_branch.encode("utf-8")) > 1024
        ):
            errors.append("merge_guard_head_branch_missing_or_invalid")
        if viewed.get("headRefOid") != expected_head:
            errors.append("merge_guard_head_drift")
        if viewed.get("baseRefName") != expected_base:
            errors.append("merge_guard_base_branch_drift")
        if viewed.get("mergeable") != "MERGEABLE":
            errors.append("merge_guard_mergeable_not_confirmed")
        merge_state_status = viewed.get("mergeStateStatus")
        if merge_state_status in {"UNSTABLE", "BLOCKED"}:
            required_checks = required_pr_checks_probe(
                self.repo_path,
                self.github_runner,
                repo_slug=repo_slug,
                pr_number=pr_number,
            )
            self.receipt["required_checks_probe"] = required_checks
            if required_checks.get("status") != "green":
                errors.append("merge_guard_required_checks_not_green_for_unstable_merge_state")
            elif (merge_state_status == "BLOCKED"
                  and required_checks.get("required_check_count", 0) < 1):
                errors.append("merge_guard_required_checks_absent_for_blocked_merge_state")
        elif merge_state_status != "CLEAN":
            errors.append("merge_guard_merge_state_not_clean")

        changed_files = viewed.get("changedFiles")
        raw_files = viewed.get("files")
        changed_paths: list[str] = []
        large_pr_mode = (
            type(changed_files) is int
            and _MERGE_GUARD_GITHUB_PR_FILES_API_LIMIT < changed_files
            <= _MERGE_GUARD_MAX_CHANGED_PATHS
        )
        if large_pr_mode:
            changed_paths, large_receipt, large_errors = (
                _merge_guard_exact_large_pr_paths(
                    self.repo_path, changed_files=changed_files,
                    view_files=raw_files, base_branch=expected_base,
                    pr_number=pr_number, base_sha=base_sha,
                    head_sha=expected_head,
                )
            )
            self.receipt["large_pr_paths"] = large_receipt
            errors.extend(large_errors)
        if type(changed_files) is not int or changed_files < 1:
            errors.append("merge_guard_changed_file_count_invalid")
        elif changed_files > _MERGE_GUARD_MAX_CHANGED_PATHS:
            errors.append("merge_guard_changed_file_count_exceeds_supported_limit")
        rename_or_copy_indexes = [
            index
            for index, item in enumerate(raw_files if isinstance(raw_files, list) else [])
            if isinstance(item, dict)
            and item.get("changeType") in {"RENAMED", "COPIED"}
        ]
        requires_complete_file_projection = (
            type(changed_files) is int
            and changed_files <= _MERGE_GUARD_GITHUB_PR_FILES_API_LIMIT
            and (changed_files > 100 or bool(rename_or_copy_indexes))
        )
        if requires_complete_file_projection:
            complete_files, files_receipt, files_errors = _merge_guard_github_file_records(
                self.repo_path,
                self.github_runner,
                repo_slug=repo_slug,
                pr_number=pr_number,
            )
            self.receipt["live_files"] = files_receipt
            errors.extend(files_errors)
            if not files_errors:
                raw_files = complete_files
            else:
                if type(changed_files) is int and changed_files > 100:
                    errors.append("merge_guard_changed_file_count_exceeds_supported_limit")
                    if isinstance(raw_files, list) and len(raw_files) > 128:
                        errors.append("merge_guard_changed_path_count_exceeds_limit")
        if large_pr_mode:
            # The authenticated Git tree is complete, unlike the provider
            # file projection capped at 3,000 entries.
            pass
        elif not isinstance(raw_files, list):
            errors.append("merge_guard_changed_file_list_missing")
        else:
            for index, item in enumerate(raw_files):
                if not isinstance(item, dict):
                    errors.append(f"merge_guard_changed_file_invalid:{index}")
                    continue
                path = item.get("path")
                change_type = item.get("changeType")
                if (
                    not isinstance(path, str)
                    or not path
                    or path.startswith("/")
                    or "\x00" in path
                    or any(part in {"", ".", ".."} for part in path.split("/"))
                ):
                    errors.append(f"merge_guard_changed_path_invalid:{index}")
                    continue
                if change_type in {"RENAMED", "COPIED"}:
                    previous_path = item.get("previousPath")
                    if (
                        not isinstance(previous_path, str)
                        or not previous_path
                        or previous_path.startswith("/")
                        or "\x00" in previous_path
                        or any(
                            part in {"", ".", ".."}
                            for part in previous_path.split("/")
                        )
                        or previous_path == path
                    ):
                        errors.append(
                            f"merge_guard_changed_path_requires_previous_name:{index}"
                        )
                        continue
                    if change_type == "RENAMED":
                        changed_paths.extend((previous_path, path))
                    else:
                        changed_paths.append(path)
                    continue
                if change_type not in {"ADDED", "MODIFIED", "DELETED"}:
                    errors.append(f"merge_guard_change_type_invalid:{index}")
                    continue
                changed_paths.append(path)
            if type(changed_files) is int and changed_files != len(raw_files):
                errors.append("merge_guard_changed_file_list_incomplete")
            if (
                len(raw_files) > _MERGE_GUARD_MAX_CHANGED_PATHS
                or len(changed_paths) > _MERGE_GUARD_MAX_CHANGED_PATHS
            ):
                errors.append("merge_guard_changed_path_count_exceeds_limit")
            if len(changed_paths) != len(set(changed_paths)):
                errors.append("merge_guard_changed_paths_duplicate")
        changed_paths = sorted(set(changed_paths))
        if not changed_paths:
            errors.append("merge_guard_changed_paths_empty")
        elif (
            any(
                len(path.encode("utf-8")) > _MERGE_GUARD_MAX_SINGLE_CHANGED_PATH_BYTES
                for path in changed_paths
            )
            or len(_canonical_json(changed_paths).encode("utf-8"))
            > _MERGE_GUARD_MAX_CHANGED_PATH_BYTES
        ):
            errors.append("merge_guard_changed_paths_exceed_byte_limit")

        diff_args = ["pr", "diff", str(pr_number), "--repo", repo_slug]
        try:
            diff_raw = self.github_runner(self.repo_path, diff_args)
        except Exception as exc:
            errors.append(f"merge_guard_live_diff_exception:{type(exc).__name__}")
            return None, errors
        diff_info = _merge_guard_result_info(diff_raw)
        provider_stdout_bytes = (
            diff_info["stdout_bytes"]
            if isinstance(diff_info.get("stdout_bytes"), bytes)
            else diff_info["stdout"].encode("utf-8")
        )
        provider_attempt = {
            "command": ["gh", *diff_args],
            "returncode": diff_info["returncode"],
            "stdout_sha256": hashlib.sha256(provider_stdout_bytes).hexdigest(),
            "stderr_sha256": hashlib.sha256(diff_info["stderr"].encode()).hexdigest(),
            "source_bytes": len(provider_stdout_bytes),
        }
        raw_live_diff_bytes = provider_stdout_bytes
        diff_source = (
            "raw-command-bytes"
            if isinstance(diff_info.get("stdout_bytes"), bytes)
            else "utf8-runner-text-exact-fallback"
        )
        selected_diff_returncode = diff_info["returncode"]
        if type(changed_files) is int and _merge_guard_github_diff_too_large(
            diff_info, changed_files=changed_files
        ):
            if large_pr_mode and not large_errors:
                # The exact revisions and complete no-rename inventory were
                # already verified in this same invocation.
                object_receipt = large_receipt["git_objects"]
                object_errors: list[str] = []
                local_paths = changed_paths
                local_paths_info = large_receipt["local_paths"]
                local_path_errors: list[str] = []
            else:
                object_receipt, object_errors = _merge_guard_ensure_pr_objects(
                    self.repo_path,
                    base_branch=expected_base,
                    pr_number=pr_number,
                    base_sha=base_sha,
                    head_sha=expected_head,
                )
                local_paths = []
                local_paths_info = {"skipped": bool(object_errors)}
                local_path_errors = []
                if not object_errors:
                    local_paths, local_paths_info, local_path_errors = (
                        _merge_guard_local_changed_paths(
                            self.repo_path, base_sha=base_sha, head_sha=expected_head
                        )
                    )
            self.receipt["local_object_fallback"] = object_receipt
            errors.extend(object_errors)
            self.receipt["local_changed_paths_fallback"] = local_paths_info
            errors.extend(local_path_errors)
            if not local_path_errors and local_paths != changed_paths:
                errors.append("merge_guard_local_changed_paths_drift")
            if not local_path_errors and local_paths == changed_paths:
                local_diff, local_diff_info, local_diff_errors = _merge_guard_local_diff_bytes(
                    self.repo_path, base_sha=base_sha, head_sha=expected_head
                )
                self.receipt["local_diff_fallback"] = local_diff_info
                errors.extend(local_diff_errors)
                if not local_diff_errors:
                    raw_live_diff_bytes = local_diff
                    diff_source = "local-bound-git-diff-after-github-too-large"
                    selected_diff_returncode = 0
        live_diff_bytes = canonicalize_github_pr_diff_identity(raw_live_diff_bytes)
        canonical_live_diff_sha256 = github_pr_diff_identity_sha256(raw_live_diff_bytes)
        previous_canonical_live_diff_sha256 = github_pr_diff_identity_sha256_v1(
            raw_live_diff_bytes
        )
        raw_live_diff_sha256 = hashlib.sha256(raw_live_diff_bytes).hexdigest()
        provider_raw_identity_available = (
            selected_diff_returncode == 0
            and diff_source in {
                "raw-command-bytes",
                "utf8-runner-text-exact-fallback",
            }
        )
        if expected_diff == canonical_live_diff_sha256:
            binding_diff_sha256 = canonical_live_diff_sha256
            diff_identity_mode = "canonical"
        elif expected_diff == previous_canonical_live_diff_sha256:
            binding_diff_sha256 = previous_canonical_live_diff_sha256
            diff_identity_mode = "canonical-v1-compat"
        elif provider_raw_identity_available and expected_diff == raw_live_diff_sha256:
            # Compatibility for immutable review evidence created before the
            # GitHub index-OID canonicalization contract.  This is deliberately
            # narrower than the canonical identity: the expected digest must
            # match the exact provider bytes read by this guard invocation.
            binding_diff_sha256 = raw_live_diff_sha256
            diff_identity_mode = "raw-current-provider-compat"
        else:
            binding_diff_sha256 = canonical_live_diff_sha256
            diff_identity_mode = "unmatched"
        # GitHub's HTTP 406 file/line cap has no provider patch bytes.
        # The local fallback above already proved the paths and the exact
        # merge-base/head pair using pinned HEAD attributes. Admit the
        # authenticated first-party full-index review only after matching its
        # literal signed bytes AND the fallback's canonical file hunks.
        if (
            diff_identity_mode == "unmatched"
            and diff_source == "local-bound-git-diff-after-github-too-large"
        ):
            equivalent, full_index_evidence = (
                _merge_guard_first_party_full_index_fallback_equivalence(
                    self.repo_path, base_sha=base_sha, head_sha=expected_head,
                    expected_sha256=expected_diff,
                    fallback_diff=raw_live_diff_bytes,
                    fallback_receipt=self.receipt.get("local_diff_fallback"),
                )
            )
            self.receipt["first_party_full_index_fallback_equivalence"] = (
                full_index_evidence
            )
            if equivalent:
                binding_diff_sha256 = expected_diff
                diff_identity_mode = "first-party-full-index-pinned-fallback-proven"
        # A completed independent review may bind GitHub's per-commit
        # "--patch" mbox instead of the default cumulative PR diff. Admit
        # its digest only after proving byte-for-byte equivalent file hunks
        # against the live default diff at this exact head/base.
        patch_diff_sha256 = None
        if diff_identity_mode == "unmatched" and provider_raw_identity_available:
            patch_args = [*diff_args, "--patch"]
            try:
                patch_raw = self.github_runner(self.repo_path, patch_args)
                patch_info = _merge_guard_result_info(patch_raw)
                patch_stdout = (
                    patch_info["stdout_bytes"]
                    if isinstance(patch_info.get("stdout_bytes"), bytes)
                    else patch_info["stdout"].encode("utf-8")
                )
                patch_proven_equivalent = (
                    patch_info["returncode"] == 0
                    and _merge_guard_mbox_patch_matches_diff(
                        patch_stdout, raw_live_diff_bytes, expected_head
                    )
                )
                patch_digest = (
                    github_pr_diff_identity_sha256(patch_stdout)
                    if patch_info["returncode"] == 0
                    and len(patch_stdout) <= _MERGE_GUARD_MAX_DIFF_BYTES
                    else None
                )
                self.receipt["live_patch_diff"] = {
                    "command": ["gh", *patch_args],
                    "returncode": patch_info["returncode"],
                    "stdout_sha256": hashlib.sha256(patch_stdout).hexdigest(),
                    "canonical_sha256": patch_digest,
                    "proven_equivalent": patch_proven_equivalent,
                }
                if patch_proven_equivalent:
                    patch_diff_sha256 = patch_digest
                    if expected_diff == patch_digest:
                        binding_diff_sha256 = patch_digest
                        diff_identity_mode = "mbox-patch-proven-equivalent"
            except Exception as exc:
                self.receipt["live_patch_diff"] = {
                    "command": ["gh", *patch_args],
                    "error": f"{type(exc).__name__}",
                    "proven_equivalent": False,
                }
        # Legacy immutable reviewers may bind raw local Git diff bytes, not
        # GitHub's rendering. Admit them only after exact local/remote proof.
        if diff_identity_mode == "unmatched" and provider_raw_identity_available:
            local_equivalent, local_evidence = _merge_guard_legacy_local_review_diff_identity(
                self.repo_path,
                base_sha=base_sha,
                head_sha=expected_head,
                expected_sha256=expected_diff,
                provider_diff=raw_live_diff_bytes,
                changed_paths=changed_paths,
            )
            self.receipt["local_review_diff_equivalence"] = local_evidence
            if local_equivalent:
                binding_diff_sha256 = expected_diff
                diff_identity_mode = "local-review-diff-proven-equivalent"
        diff_canonicalization = diff_source
        if live_diff_bytes != raw_live_diff_bytes:
            diff_canonicalization += "+" + GITHUB_PR_DIFF_IDENTITY_CANONICALIZATION
        self.receipt["live_diff"] = {
            "command": ["gh", *diff_args],
            "returncode": selected_diff_returncode,
            "provider_attempt": provider_attempt,
            "source": diff_source,
            "source_bytes": len(raw_live_diff_bytes),
            "bytes": len(live_diff_bytes),
            "canonicalization": diff_canonicalization,
            "raw_sha256": raw_live_diff_sha256,
            "sha256": canonical_live_diff_sha256,
            "previous_canonical_sha256": previous_canonical_live_diff_sha256,
            "binding_sha256": binding_diff_sha256,
            "identity_mode": diff_identity_mode,
            "stderr_sha256": hashlib.sha256(diff_info["stderr"].encode()).hexdigest(),
        }
        if selected_diff_returncode != 0:
            errors.append("merge_guard_live_diff_failed")
        elif not live_diff_bytes:
            errors.append("merge_guard_live_diff_empty")
        elif binding_diff_sha256 != expected_diff:
            errors.append("merge_guard_diff_drift")
        bindings = {
            "repository": repo_slug,
            "pull_request": pr_number,
            "base_branch": expected_base,
            "base_sha": base_sha,
            "expected_base_sha": expected_base_sha,
            "head_branch": head_branch,
            "head_sha": expected_head,
            "is_cross_repository": viewed.get("isCrossRepository"),
            "merge_state_status": merge_state_status,
            "diff_sha256": binding_diff_sha256,
            "canonical_diff_sha256": canonical_live_diff_sha256,
            "previous_canonical_diff_sha256": previous_canonical_live_diff_sha256,
            "raw_diff_sha256": raw_live_diff_sha256,
            "patch_diff_sha256": patch_diff_sha256,
            "diff_identity_mode": diff_identity_mode,
            "execution_intent_sha256": self.execution_intent_sha256,
            "changed_paths": changed_paths,
            "changed_paths_sha256": _sha256_json(changed_paths),
        }
        if not errors:
            errors.extend(
                self._revalidate_codex_review(bindings, phase="initial")
            )
        return bindings, errors

    def _revalidate_dispatch_bindings(self, bindings: dict[str, Any]) -> list[str]:
        target = self.action["target"]
        errors: list[str] = []
        view_args = [
            "pr",
            "view",
            str(target["pr"]),
            "--repo",
            str(target["repo"]),
            "--json",
            "number,state,headRefName,headRefOid,baseRefName,baseRefOid,isCrossRepository,isDraft,mergeable,mergeStateStatus",
        ]
        try:
            raw = self.github_runner(self.repo_path, view_args)
        except Exception as exc:
            errors.append(f"merge_guard_dispatch_revalidation_exception:{type(exc).__name__}")
            self.receipt["dispatch_revalidation"] = {
                "command": ["gh", *view_args],
                "errors": list(errors),
            }
            return errors
        info = _merge_guard_result_info(raw)
        stdout_bytes = (
            info["stdout_bytes"]
            if isinstance(info.get("stdout_bytes"), bytes)
            else info["stdout"].encode("utf-8")
        )
        self.receipt["dispatch_revalidation"] = {
            "command": ["gh", *view_args],
            "returncode": info["returncode"],
            "stdout_sha256": hashlib.sha256(stdout_bytes).hexdigest(),
            "stderr_sha256": hashlib.sha256(info["stderr"].encode("utf-8")).hexdigest(),
        }
        if info["returncode"] != 0:
            errors.append("merge_guard_dispatch_revalidation_failed")
            return errors
        try:
            viewed = json.loads(info["stdout"])
        except json.JSONDecodeError:
            errors.append("merge_guard_dispatch_revalidation_invalid_json")
            return errors
        if not isinstance(viewed, dict):
            errors.append("merge_guard_dispatch_revalidation_not_object")
            return errors
        expected = {
            "number": bindings["pull_request"],
            "state": "OPEN",
            "headRefName": bindings["head_branch"],
            "headRefOid": bindings["head_sha"],
            "baseRefName": bindings["base_branch"],
            "baseRefOid": bindings["base_sha"],
            "isDraft": False,
            "mergeable": "MERGEABLE",
        }
        if isinstance(bindings.get("is_cross_repository"), bool):
            expected["isCrossRepository"] = bindings["is_cross_repository"]
        for field, expected_value in expected.items():
            if viewed.get(field) != expected_value:
                errors.append(f"merge_guard_dispatch_revalidation_drift:{field}")
        dispatch_merge_state = viewed.get("mergeStateStatus")
        if dispatch_merge_state in {"UNSTABLE", "BLOCKED"}:
            required_checks = required_pr_checks_probe(
                self.repo_path,
                self.github_runner,
                repo_slug=str(bindings["repository"]),
                pr_number=int(bindings["pull_request"]),
            )
            self.receipt["dispatch_required_checks_probe"] = required_checks
            if required_checks.get("status") != "green":
                errors.append(
                    "merge_guard_dispatch_required_checks_not_green_for_unstable_merge_state"
                )
            elif (dispatch_merge_state == "BLOCKED"
                  and required_checks.get("required_check_count", 0) < 1):
                errors.append(
                    "merge_guard_dispatch_required_checks_absent_for_blocked_merge_state"
                )
        elif dispatch_merge_state != "CLEAN":
            errors.append("merge_guard_dispatch_revalidation_drift:mergeStateStatus")
        self.receipt["dispatch_revalidation"]["errors"] = list(errors)
        self.receipt["dispatch_revalidation"]["binding_sha256"] = _sha256_json(
            {
                **{field: viewed.get(field) for field in sorted(expected)},
                "mergeStateStatus": dispatch_merge_state,
            }
        )
        (
            base_update_guard,
            base_update_guard_evidence,
            base_update_guard_errors,
        ) = verify_github_base_update_guard(
            self.repo_path,
            self.github_runner,
            repo_slug=str(bindings["repository"]),
            base_branch=str(bindings["base_branch"]),
        )
        base_update_guard_evidence["policy"] = base_update_guard
        self.receipt["dispatch_base_update_guard"] = base_update_guard_evidence
        errors.extend(base_update_guard_errors)
        ci = self.parameters.get("ci_evidence")
        local_policy = None
        if (
            not errors and isinstance(base_update_guard, dict)
            and base_update_guard.get("mode") == "exact_base_git_cas"
            and bindings["repository"] == "heimgewebe/infra"
        ):
            try:
                local_policy = _infra_local_validation_policy_blob(
                    self.repo_path, repo_slug=str(bindings["repository"]),
                    base_sha=str(bindings["base_sha"]), head_sha=str(bindings["head_sha"]),
                )
            except (OSError, RuntimeError, TypeError, ValueError):
                errors.append("merge_guard_dispatch_local_validation_policy_drift")
        if (
            not errors
            and isinstance(ci, dict)
            and (
                local_policy is not None
                or ci.get("source") in (
                    REPOSITORY_POLICY_CI_SOURCE, REPOSITORY_LOCAL_VALIDATION_CI_SOURCE,
                )
            )
        ):
            required = required_pr_checks_probe(
                self.repo_path, self.github_runner,
                repo_slug=str(bindings["repository"]),
                pr_number=int(bindings["pull_request"]),
            )
            if (
                local_policy is not None
                and ci.get("source") not in (
                    REPOSITORY_POLICY_CI_SOURCE, REPOSITORY_LOCAL_VALIDATION_CI_SOURCE,
                )
                and required.get("status") == "green"
                and type(required.get("required_check_count")) is int
                and required["required_check_count"] > 0
            ):
                # A nonempty actual required-check set remains authoritative.
                self.receipt["dispatch_required_checks_probe"] = required
            else:
                observed_ci = repository_policy_ci_probe(
                    self.repo_path, self.github_runner,
                    repo_slug=str(bindings["repository"]),
                    pr_number=int(bindings["pull_request"]),
                    base_branch=str(bindings["base_branch"]),
                    base_sha=str(bindings["base_sha"]),
                    head_branch=str(bindings["head_branch"]),
                    head_sha=str(bindings["head_sha"]),
                    is_cross_repository=viewed.get("isCrossRepository"),
                    merge_state=dispatch_merge_state,
                    base_update_guard=base_update_guard,
                    required_checks=required,
                    **({"local_validation_task_id": ci.get("local_validation_task_id")}
                       if ci.get("source") == REPOSITORY_LOCAL_VALIDATION_CI_SOURCE else {}),
                )
                self.receipt["dispatch_repository_policy_ci"] = observed_ci
                if (
                    observed_ci.get("status") != "green"
                    or observed_ci.get("source") != ci.get("source")
                    or observed_ci.get("binding_sha256") != ci.get("binding_sha256")
                    or observed_ci.get("required_check_names") != ci.get("required_check_names")
                    or observed_ci.get("required_check_count") != ci.get("required_check_count")
                    or ci.get("base_sha") != bindings["base_sha"]
                    or ci.get("head_sha") != bindings["head_sha"]
                ):
                    errors.append("merge_guard_dispatch_repository_policy_ci_not_exact_green")
        if not errors:
            errors.extend(
                self._revalidate_codex_review(bindings, phase="dispatch")
            )
        self.receipt["dispatch_revalidation"]["errors"] = list(errors)
        return errors

    def __call__(self, repo_path: Path, args: list[str]) -> dict[str, Any]:
        if args[:2] != ["pr", "merge"]:
            result = self.github_runner(repo_path, args)
            if self._is_repository_policy_query(args):
                self._capture_repository_policy_snapshot(args, result)
            elif (
                self.branch_merge_policy_args is None
                and self._is_branch_merge_policy_query(args)
            ):
                self._capture_branch_merge_policy_snapshot(args, result)
            if (
                args[:2] == ["pr", "view"]
                and self.receipt.get("dispatch_mode") == "exact_base_git_cas"
                and isinstance(self.receipt.get("exact_base_git_cas_merge"), dict)
                and self.receipt["exact_base_git_cas_merge"].get("status")
                == "pushed_and_read_back"
            ):
                info = _merge_guard_result_info(result)
                expected_merge = self.receipt["exact_base_git_cas_merge"].get(
                    "merge_sha"
                )
                evidence: dict[str, Any] = {
                    "returncode": info["returncode"],
                    "expected_merge_sha": expected_merge,
                    "matched": False,
                }
                if info["returncode"] == 0:
                    try:
                        viewed = json.loads(info["stdout"])
                    except json.JSONDecodeError:
                        viewed = None
                    if isinstance(viewed, dict) and viewed.get("state") == "MERGED":
                        merge_commit = viewed.get("mergeCommit")
                        observed_merge = (
                            merge_commit.get("oid")
                            if isinstance(merge_commit, dict)
                            else None
                        )
                        evidence["observed_merge_sha"] = observed_merge
                        evidence["matched"] = (
                            isinstance(expected_merge, str)
                            and _SHA40_RE.fullmatch(expected_merge) is not None
                            and observed_merge == expected_merge
                        )
                        self.receipt["exact_base_git_cas_post_view"] = evidence
                        if not evidence["matched"]:
                            return {
                                "returncode": 1,
                                "stdout": "",
                                "stderr": (
                                    "exact-base CAS GitHub merge commit readback mismatch"
                                ),
                            }
                self.receipt["exact_base_git_cas_post_view"] = evidence
            return result
        if self.receipt["status"] != "not_reached":
            raise RuntimeError("merge lease guard permits exactly one merge dispatch")
        observed_at_ns = time.time_ns()
        try:
            resource_repository = merge_guard_repository_root(self.repo_path)
        except Exception as exc:
            self.receipt["status"] = "blocked_before_guard"
            self.receipt["observed_at_unix_ns"] = observed_at_ns
            self.receipt["errors"] = [f"merge_guard_repository_identity_failed:{type(exc).__name__}:{exc}"]
            raise RuntimeError("merge lease guard repository identity failed") from exc
        bindings, errors = self._live_bindings()
        self.receipt["observed_at_unix_ns"] = observed_at_ns
        self.receipt["bindings"] = bindings
        if errors or bindings is None:
            self.receipt["status"] = "blocked_before_guard"
            self.receipt["errors"] = errors
            raise RuntimeError("merge lease guard blocked: " + "; ".join(errors))

        self._require_live_bureau_run_binding(
            phase="pre-acquisition", blocked_status="blocked_before_guard"
        )

        resources = self.resource_authority

        target = self.action["target"]
        bindings["local_resource_repository"] = str(resource_repository)
        absolute_changed_paths = [
            str(Path(resource_repository, path))
            for path in bindings["changed_paths"]
        ]
        self.resource_keys = merge_guard_resource_keys(
            resource_repository,
            repo_slug=str(target["repo"]),
            pr_number=int(target["pr"]),
            base=str(target["base"]),
            head=str(bindings["head_branch"]),
        )
        self.owner_id = "captain-merge:" + hashlib.sha256(
            f"{self.execution_intent_sha256}:{time.time_ns()}".encode("utf-8")
        ).hexdigest()[:24]
        metadata_bindings = {
            key: value for key, value in bindings.items() if key != "changed_paths"
        }
        metadata = {
            "merge_guard": {
                **metadata_bindings,
                "changed_path_count": len(bindings["changed_paths"]),
                "resource_keys_sha256": _sha256_json(self.resource_keys),
                "observed_at_unix_ns": observed_at_ns,
            }
        }
        try:
            self.acquisition = resources.acquire_merge_guard_resources(
                self.owner_id,
                self.lease_owner_id,
                self.resource_keys,
                repository=str(resource_repository),
                changed_paths=absolute_changed_paths,
                purpose=(
                    f"Captain atomic merge guard for {bindings['repository']}#{bindings['pull_request']} "
                    f"head={bindings['head_sha']} diff={bindings['diff_sha256']}"
                ),
                ttl_seconds=_MERGE_GUARD_TTL_SECONDS,
                metadata=metadata,
                delegated_task=self.server_task_lease_delegation,
                delegated_operator=self.server_operator_lease_delegation,
                delegated_bureau=self.server_bureau_run_lease_delegation,
            )
        except Exception as exc:
            self.receipt["status"] = "blocked_by_live_lease"
            self.receipt["errors"] = [f"{type(exc).__name__}:{exc}"]
            self.receipt["resource_keys"] = self.resource_keys
            raise RuntimeError("merge lease guard acquisition failed") from exc

        self.resource_keys = list(self.acquisition["resource_keys"])
        self.held_resource_keys = list(self.acquisition["held_resource_keys"])
        operation_nonconflicts = list(
            self.acquisition.get("operation_nonconflicts", [])
        )
        operation_nonconflicts_sha256 = self.acquisition.get(
            "operation_nonconflicts_sha256"
        )
        if operation_nonconflicts_sha256 != _sha256_json(operation_nonconflicts):
            raise RuntimeError("merge lease guard operation non-conflict evidence drift")
        lease_snapshot = {
            "observed_leases": self.acquisition["observed_leases"],
            "operation_nonconflicts": operation_nonconflicts,
            "operation_nonconflicts_sha256": operation_nonconflicts_sha256,
            "acquired_leases": self.acquisition["acquired_leases"],
            "held_resource_keys": self.held_resource_keys,
        }
        self.receipt.update(
            {
                "status": "guard_acquired",
                "contract_satisfied": True,
                "owner_id": self.owner_id,
                "resource_keys": self.resource_keys,
                "resource_keys_sha256": _sha256_json(self.resource_keys),
                "lease_snapshot": lease_snapshot,
                "lease_snapshot_sha256": _sha256_json(lease_snapshot),
                "lease_owner_id": self.lease_owner_id,
                "lease_owner_source": self.lease_owner_source,
                "changed_paths": bindings["changed_paths"],
                "changed_paths_sha256": bindings["changed_paths_sha256"],
                "held_resource_keys": self.held_resource_keys,
                "operation_nonconflicts": operation_nonconflicts,
                "operation_nonconflicts_sha256": operation_nonconflicts_sha256,
                "guard_acquired_at_unix": self.acquisition["observed_at_unix"],
                "lease_snapshot_observed_at_unix_ns": self.acquisition[
                    "observed_at_unix_ns"
                ],
                "guard_expires_at_unix": self.acquisition["expires_at_unix"],
                "delegated_task_id": self.acquisition.get("delegated_task_id"),
                "task_authority_adoption_sha256": (
                    self.acquisition.get("task_authority_adoption", {}).get("binding_sha256")
                    if isinstance(self.acquisition.get("task_authority_adoption"), dict)
                    else None
                ),
                "delegated_task_resource_keys_sha256": (
                    _sha256_json(self.acquisition.get("delegated_task_resource_keys", []))
                    if self.acquisition.get("delegated_task_id") is not None
                    else None
                ),
                "delegated_operator_resource_keys_sha256": (
                    _sha256_json(
                        self.acquisition.get("delegated_operator_resource_keys", [])
                    )
                    if self.acquisition.get("delegated_operator_lease_owner_id")
                    is not None
                    else None
                ),
                "delegated_operator_target_resource_keys_sha256": (
                    _sha256_json(
                        self.acquisition.get(
                            "delegated_operator_target_resource_keys", []
                        )
                    )
                    if self.acquisition.get("delegated_operator_lease_owner_id")
                    is not None
                    else None
                ),
                "delegated_operator_lease_bindings_sha256": self.acquisition.get(
                    "delegated_operator_lease_bindings_sha256"
                ),
                "delegated_operator_delegation_sha256": self.acquisition.get(
                    "delegated_operator_delegation_sha256"
                ),
                "delegated_operator_authority_key": self.acquisition.get(
                    "delegated_operator_authority_key"
                ),
                "delegated_bureau_resource_keys_sha256": (
                    _sha256_json(
                        self.acquisition.get("delegated_bureau_resource_keys", [])
                    )
                    if self.acquisition.get("delegated_bureau_run_id") is not None
                    else None
                ),
                "delegated_bureau_target_resource_keys_sha256": (
                    _sha256_json(
                        self.acquisition.get(
                            "delegated_bureau_target_resource_keys", []
                        )
                    )
                    if self.acquisition.get("delegated_bureau_run_id") is not None
                    else None
                ),
                "delegated_bureau_lease_bindings_sha256": self.acquisition.get(
                    "delegated_bureau_lease_bindings_sha256"
                ),
                "delegated_bureau_delegation_sha256": self.acquisition.get(
                    "delegated_bureau_delegation_sha256"
                ),
            }
        )
        decision_binding = {
            "schema_version": decision_reviews.BINDING_SCHEMA_VERSION,
            "kind": decision_reviews.BINDING_KIND,
            "repo": str(bindings["repository"]),
            "pr": int(bindings["pull_request"]),
            "head_sha": str(bindings["head_sha"]),
            "base_sha": str(bindings["base_sha"]),
            "diff_sha256": str(bindings["diff_sha256"]),
            "slot": "merge-guard-lock",
        }
        # The same per-PR/head lock is taken by grabowski_job_start whenever a
        # reviewer is declared decision-bound.  Holding it through the final
        # live revalidation and GitHub merge dispatch closes the registration
        # TOCTOU: a reviewer cannot become decision-bound between reconciliation
        # and the merge call and then be omitted from this decision.
        with decision_reviews.decision_review_lock(decision_binding), \
                _first_party_merge_signer_snapshot_guard(
                    self.parameters.get("review_evidence"),
                ):
            equivalent_review_diff_sha256s = _verified_decision_review_diff_aliases(
                bindings, self.receipt.get("live_diff")
            )
            decision_reconciliation = decision_reviews.reconcile_for_captain(
                repo=str(bindings["repository"]),
                pr=int(bindings["pull_request"]),
                head_sha=str(bindings["head_sha"]),
                base_sha=str(bindings["base_sha"]),
                diff_sha256=str(bindings["diff_sha256"]),
                equivalent_diff_sha256s=equivalent_review_diff_sha256s,
            )
            self.receipt["decision_bound_review_reconciliation"] = (
                decision_reconciliation
            )
            independent_requirement = independent_review_requirement(self.parameters)
            independent_summary = independent_review_reconciliation_summary(
                decision_reconciliation
            )
            independent_pass_count = int(independent_summary["pass_count"])
            independent_errors = [
                *independent_requirement["errors"],
                *independent_summary["errors"],
            ]
            if independent_requirement["required"] and (
                decision_reconciliation.get("status") != "settled"
                or independent_pass_count < 1
            ):
                independent_errors.append("merge_guard_independent_review_pass_missing")
            if independent_requirement["review_tier"] != "high_critical":
                independent_errors.extend(
                    _signed_first_party_material_history_errors(bindings)
                )
            independent_errors = sorted(set(independent_errors))
            self.receipt["independent_review_revalidation"] = {
                **independent_requirement,
                **{
                    key: value
                    for key, value in independent_summary.items()
                    if key != "errors"
                },
                "reconciliation_status": decision_reconciliation.get("status"),
                "status": "blocked" if independent_errors else (
                    "settled" if independent_requirement["required"] else "not_required"
                ),
                "errors": independent_errors,
            }
            optional_review = decision_review_blocking_errors(
                decision_reconciliation,
                independent_required=independent_requirement["required"],
            )
            self.receipt["optional_review_unavailability"] = {
                "status": optional_review["status"],
                "ignored_unavailable": optional_review["ignored_unavailable"],
            }
            revalidation_errors = list(optional_review["errors"])
            revalidation_errors.extend(independent_errors)
            revalidation_errors.extend(self._revalidate_dispatch_bindings(bindings))
            revalidation_errors.extend(self._revalidate_repository_policy())
            revalidation_errors.extend(self._revalidate_branch_merge_policy())
            if revalidation_errors:
                self.receipt["status"] = "blocked_after_guard_revalidation"
                self.receipt["contract_satisfied"] = False
                self.receipt["errors"] = revalidation_errors
                raise RuntimeError(
                    "merge lease guard dispatch revalidation blocked: "
                    + "; ".join(revalidation_errors)
                )
            dispatch_guard = self.receipt.get("dispatch_base_update_guard", {})
            dispatch_policy = (
                dispatch_guard.get("policy")
                if isinstance(dispatch_guard, dict)
                else None
            )
            dispatch_mode = (
                dispatch_policy.get("mode")
                if isinstance(dispatch_policy, dict)
                else None
            )
            if (
                dispatch_mode == "strict_required_status_checks_ruleset"
                and dispatch_guard.get("merge_queue_present") is False
            ):
                queue_entry, queue_evidence, queue_errors = None, {
                    "state": "not_applicable_queue_absent",
                    "active_rules_sha256": dispatch_policy["active_rules_sha256"],
                    "errors": [],
                }, []
            else:
                queue_entry, queue_evidence, queue_errors = _dispatch_merge_queue_readback(
                    self.repo_path,
                    self.github_runner,
                    repo_slug=str(bindings["repository"]),
                    pr_number=int(bindings["pull_request"]),
                    expected_head=str(bindings["head_sha"]),
                    expected_base=str(bindings["base_branch"]),
                    expected_base_sha=str(bindings["base_sha"]),
                )
            self.receipt["dispatch_merge_queue_readback"] = queue_evidence
            if queue_errors:
                self.receipt["status"] = "blocked_after_guard_revalidation"
                self.receipt["contract_satisfied"] = False
                self.receipt["errors"] = list(queue_errors)
                raise RuntimeError(
                    "merge lease guard queue revalidation blocked: "
                    + "; ".join(queue_errors)
                )
            if queue_entry is not None:
                safely_reconcilable = (
                    dispatch_mode == "strict_required_status_checks_ruleset"
                )
                reconciliation = {
                    "schema_version": 1,
                    "kind": "grabowski_merge_queue_dispatch_reconciliation",
                    "status": "scheduled" if safely_reconcilable else "blocked",
                    "base_update_guard_mode": dispatch_mode,
                    "duplicate_dispatch_prevented": True,
                    "entry_sha256": _sha256_json(queue_entry),
                    "does_not_establish": [
                        "identity_of_queueing_actor",
                        "future_queue_completion",
                        "absence_of_noncooperating_external_github_actors",
                    ],
                }
                self.receipt["dispatch_merge_queue_reconciliation"] = reconciliation
                self.receipt["dispatch_mode"] = dispatch_mode
                if not safely_reconcilable:
                    error = "merge_queue_requires_server_enforced_base_update_guard"
                    self.receipt["status"] = "blocked_after_guard_revalidation"
                    self.receipt["contract_satisfied"] = False
                    self.receipt["errors"] = [error]
                else:
                    self.receipt["status"] = "queue_reconciled_before_dispatch"
                raise CaptainMergeQueueObservedUnderGuard(
                    entry=queue_entry,
                    base_update_guard_mode=dispatch_mode,
                    safely_reconcilable=safely_reconcilable,
                )
            if dispatch_mode == "exact_base_git_cas":
                expected_head = str(bindings["head_sha"])
                scope_error = _exact_base_git_cas_pr_scope_error(bindings)
                if scope_error is not None:
                    self.receipt["status"] = "blocked_after_guard_revalidation"
                    self.receipt["contract_satisfied"] = False
                    self.receipt["errors"] = [scope_error]
                    raise RuntimeError(
                        "merge lease guard plan fallback requires same-repository PR"
                    )
                effect_scope_errors = _exact_base_git_cas_effect_scope_errors(
                    self.action
                )
                if effect_scope_errors:
                    self.receipt["status"] = "blocked_after_guard_revalidation"
                    self.receipt["contract_satisfied"] = False
                    self.receipt["errors"] = effect_scope_errors
                    raise RuntimeError(
                        "merge lease guard plan fallback requires explicit branch-deletion scope"
                    )
                if "--merge" not in args:
                    self.receipt["status"] = "blocked_after_guard_revalidation"
                    self.receipt["contract_satisfied"] = False
                    self.receipt["errors"] = [
                        "merge_guard_plan_fallback_requires_merge_commit_method"
                    ]
                    raise RuntimeError(
                        "merge lease guard plan fallback requires merge-commit method"
                    )
                try:
                    match_index = args.index("--match-head-commit")
                    matched_head = args[match_index + 1]
                except (ValueError, IndexError):
                    matched_head = None
                if matched_head != expected_head:
                    self.receipt["status"] = "blocked_after_guard_revalidation"
                    self.receipt["contract_satisfied"] = False
                    self.receipt["errors"] = [
                        "merge_guard_plan_fallback_head_binding_missing"
                    ]
                    raise RuntimeError(
                        "merge lease guard plan fallback head binding missing"
                    )

                def mark_dispatch() -> None:
                    # CAS construction can take time. Revalidate the exact
                    # repository-policy CI and live PR again at the actual
                    # push boundary, not just before constructing the merge.
                    ci = self.parameters.get("ci_evidence")
                    if (
                        isinstance(ci, dict)
                        and ci.get("source") in (
                            REPOSITORY_POLICY_CI_SOURCE, REPOSITORY_LOCAL_VALIDATION_CI_SOURCE,
                        )
                    ):
                        final_errors = self._revalidate_dispatch_bindings(bindings)
                        if final_errors:
                            self.receipt["status"] = "blocked_after_guard_revalidation"
                            self.receipt["contract_satisfied"] = False
                            self.receipt["errors"] = final_errors
                            raise RuntimeError(
                                "repository-policy CI changed before CAS dispatch: "
                                + "; ".join(final_errors)
                            )
                    self._require_live_bureau_run_binding(
                        phase="pre-dispatch",
                        blocked_status="blocked_after_guard_revalidation",
                    )
                    self.receipt["dispatch_at_unix_ns"] = time.time_ns()
                    self.receipt["dispatch_called"] = True
                    self.dispatch_called = True

                self.receipt["dispatch_mode"] = dispatch_mode
                result, fallback_evidence = _exact_base_git_cas_merge(
                    self.repo_path,
                    repo_slug=str(bindings["repository"]),
                    base_branch=str(bindings["base_branch"]),
                    base_sha=str(bindings["base_sha"]),
                    head_sha=expected_head,
                    head_branch=str(bindings["head_branch"]),
                    pr_number=int(bindings["pull_request"]),
                    github_runner=self.github_runner,
                    on_dispatch=mark_dispatch,
                )
                self.receipt["exact_base_git_cas_merge"] = fallback_evidence
                return result

            # GitHub's gh pr merge may invoke enablePullRequestAutoMerge
            # even for an active merge queue. Enqueue directly, once, only
            # under the same authoritative queue rules and exact-head guard.
            dispatch_args = args
            if dispatch_guard.get("merge_queue_present") is True:
                node_id = queue_evidence.get("pull_request_node_id")
                methods = dispatch_guard.get("merge_queue_methods", [])
                flags = [method for method in ("merge", "squash", "rebase") if f"--{method}" in args]
                queue_methods = {
                    method.lower() if isinstance(method, str) else None
                    for method in methods
                }
                queue_method = next(iter(queue_methods)) if len(queue_methods) == 1 else None
                policy_field = {
                    "merge": "allow_merge_commit",
                    "squash": "allow_squash_merge",
                    "rebase": "allow_rebase_merge",
                }.get(queue_method)
                requested_method = self.action["target"].get("merge_method")
                method_matches = (
                    len(flags) == 1
                    and policy_field is not None
                    and (self.repository_policy_snapshot or {}).get(policy_field) is True
                    and (
                        requested_method is None
                        or requested_method == queue_method == flags[0]
                    )
                )
                if (
                    dispatch_mode != "strict_required_status_checks_ruleset"
                    or not method_matches
                    or not isinstance(node_id, str)
                    or not node_id.strip()
                ):
                    self.receipt["status"] = "blocked_after_guard_revalidation"
                    self.receipt["contract_satisfied"] = False
                    self.receipt["errors"] = ["merge_guard_native_enqueue_binding_invalid"]
                    raise RuntimeError("native merge queue identity or method not proven")
                query = (
                    "mutation($pr:ID!,$head:GitObjectID!){"
                    "enqueuePullRequest(input:{pullRequestId:$pr,expectedHeadOid:$head,jump:false})"
                    "{mergeQueueEntry{id position}}}"
                )
                dispatch_args = [
                    "api", "graphql", "-f", f"query={query}",
                    "-f", f"pr={node_id}", "-f", f"head={bindings['head_sha']}",
                ]
                self.receipt["dispatch_mode"] = "github_native_merge_queue_enqueue"
                self.receipt["native_enqueue_command"] = ["gh", *dispatch_args]
                self.receipt["native_enqueue_merge_method"] = queue_method
                self.receipt["native_enqueue_method_source"] = (
                    "explicit_target" if requested_method is not None else "active_queue_rule"
                )
            else:
                self.receipt["dispatch_mode"] = "github_pr_merge"
            self._require_live_bureau_run_binding(
                phase="pre-dispatch",
                blocked_status="blocked_after_guard_revalidation",
            )
            self.receipt["dispatch_at_unix_ns"] = time.time_ns()
            self.receipt["dispatch_called"] = True
            self.dispatch_called = True
            return self.github_runner(repo_path, dispatch_args)

    def reconcile_exact_base_git_cas_closed_pr(
        self,
        *,
        viewed: dict[str, Any] | None,
        verify_errors: list[str],
        queue_errors: list[str],
        repo_slug: str,
        pr_number: int,
        expected_head: str,
        expected_base: str,
        expected_base_sha: str,
    ) -> tuple[dict[str, Any] | None, list[str]]:
        """Reconcile proven exact-base CAS success when GitHub merge metadata stays CLOSED.

        This is deliberately narrower than treating CLOSED as MERGED.  It accepts
        only the server-owned exact-base CAS receipt after the atomic base update
        and head deletion were both read back successfully for the exact bound PR.
        """

        errors: list[str] = []
        if verify_errors != ["pr_not_merged_after_execution"]:
            errors.append("exact_base_cas_reconciliation_verify_error_shape_mismatch")
        unexpected_queue_errors = [
            error
            for error in queue_errors
            if error != "merge_queue_pr_state_not_open"
        ]
        if unexpected_queue_errors:
            errors.extend(
                f"exact_base_cas_reconciliation_queue_error:{error}"
                for error in unexpected_queue_errors
            )
        if not isinstance(viewed, dict):
            errors.append("exact_base_cas_reconciliation_pr_view_missing")
        else:
            if viewed.get("number") != pr_number:
                errors.append("exact_base_cas_reconciliation_pr_number_mismatch")
            if viewed.get("state") != "CLOSED":
                errors.append("exact_base_cas_reconciliation_pr_not_closed")
            if "mergedAt" not in viewed or viewed.get("mergedAt") is not None:
                errors.append("exact_base_cas_reconciliation_pr_merged_at_not_null")
            if "mergeCommit" not in viewed or viewed.get("mergeCommit") is not None:
                errors.append("exact_base_cas_reconciliation_pr_merge_commit_not_null")
            observed_head = viewed.get("headRefOid")
            if not isinstance(observed_head, str) or observed_head != expected_head:
                errors.append("exact_base_cas_reconciliation_pr_head_mismatch")
            observed_head_branch = viewed.get("headRefName")
            if not isinstance(observed_head_branch, str) or not observed_head_branch.strip():
                errors.append("exact_base_cas_reconciliation_pr_head_branch_missing")
            head_repository = viewed.get("headRepository")
            observed_head_repository = (
                head_repository.get("nameWithOwner")
                if isinstance(head_repository, dict)
                else None
            )
            if observed_head_repository != repo_slug:
                errors.append("exact_base_cas_reconciliation_head_repository_mismatch")
            if viewed.get("isCrossRepository") is not False:
                errors.append("exact_base_cas_reconciliation_cross_repository_state_invalid")
            if viewed.get("baseRefName") != expected_base:
                errors.append("exact_base_cas_reconciliation_pr_base_mismatch")
            observed_base_sha = viewed.get("baseRefOid")
            if (
                not isinstance(observed_base_sha, str)
                or observed_base_sha != expected_base_sha
            ):
                errors.append("exact_base_cas_reconciliation_pr_base_sha_mismatch")

        exact = self.receipt.get("exact_base_git_cas_merge")
        if self.receipt.get("dispatch_mode") != "exact_base_git_cas":
            errors.append("exact_base_cas_reconciliation_dispatch_mode_mismatch")
        if not self.dispatch_called or self.receipt.get("dispatch_called") is not True:
            errors.append("exact_base_cas_reconciliation_dispatch_not_proven")
        if not isinstance(exact, dict):
            errors.append("exact_base_cas_reconciliation_receipt_missing")
            return None, errors

        expected_fields: dict[str, Any] = {
            "repository": repo_slug,
            "pull_request": pr_number,
            "base_branch": expected_base,
            "base_sha": expected_base_sha,
            "head_sha": expected_head,
            "head_branch": (
                viewed.get("headRefName")
                if isinstance(viewed, dict)
                and isinstance(viewed.get("headRefName"), str)
                and viewed.get("headRefName").strip()
                else None
            ),
            "status": "pushed_and_read_back",
            "protected_base_force_push": False,
            "head_branch_delete_with_expected_old_lease": True,
            "atomic_base_update_and_head_delete": True,
            "base_update_mode": "fast_forward_no_force",
            "verified_fast_forward_from_expected_base": True,
            "base_ref_readback_proven": True,
            "head_branch_delete_readback_proven": True,
        }
        for key, expected_value in expected_fields.items():
            if exact.get(key) != expected_value:
                errors.append(f"exact_base_cas_reconciliation_receipt_mismatch:{key}")

        merge_sha = exact.get("merge_sha")
        merge_tree_sha = exact.get("merge_tree_sha")
        if not isinstance(merge_sha, str) or _SHA40_RE.fullmatch(merge_sha) is None:
            errors.append("exact_base_cas_reconciliation_merge_sha_invalid")
        if (
            not isinstance(merge_tree_sha, str)
            or _SHA40_RE.fullmatch(merge_tree_sha) is None
        ):
            errors.append("exact_base_cas_reconciliation_merge_tree_sha_invalid")
        commit_identity = exact.get("commit_identity")
        if (
            not isinstance(commit_identity, dict)
            or commit_identity.get("status") != "resolved"
        ):
            errors.append("exact_base_cas_reconciliation_commit_identity_unresolved")

        post_view = self.receipt.get("exact_base_git_cas_post_view")
        if not isinstance(post_view, dict):
            errors.append("exact_base_cas_reconciliation_post_view_missing")
        else:
            if post_view.get("returncode") != 0:
                errors.append("exact_base_cas_reconciliation_post_view_failed")
            if post_view.get("expected_merge_sha") != merge_sha:
                errors.append("exact_base_cas_reconciliation_post_view_merge_sha_mismatch")
            if post_view.get("matched") is not False:
                errors.append("exact_base_cas_reconciliation_post_view_match_state_invalid")

        evidence = {
            "schema_version": 1,
            "kind": "grabowski_exact_base_git_cas_post_merge_reconciliation",
            "status": (
                "verified_base_mutation_pr_metadata_unsettled"
                if not errors
                else "rejected"
            ),
            "repository": repo_slug,
            "pull_request": pr_number,
            "base_branch": expected_base,
            "base_sha": expected_base_sha,
            "head_sha": expected_head,
            "head_branch": (
                viewed.get("headRefName") if isinstance(viewed, dict) else None
            ),
            "merge_sha": merge_sha if isinstance(merge_sha, str) else None,
            "pr_metadata_state": viewed.get("state") if isinstance(viewed, dict) else None,
            "github_pr_merged_metadata_verified": False,
            "base_ref_readback_proven": exact.get("base_ref_readback_proven") is True,
            "head_branch_delete_readback_proven": exact.get("head_branch_delete_readback_proven") is True,
            "duplicate_dispatch_permitted": False,
            "errors": list(errors),
            "does_not_establish": [
                "github_pr_merged_metadata",
                "github_server_side_merge_event",
                "permission_to_retry_the_merge",
                "absence_of_noncooperating_external_github_actors",
            ],
        }
        return (evidence if not errors else None), errors

    def _delegated_operator_terminal_evidence(
        self, execution_result: dict[str, Any]
    ) -> dict[str, Any] | None:
        if self.server_operator_lease_delegation is None or self.owner_id is None:
            return None
        if execution_result.get("verification_passed") is True:
            status = "success"
        elif (
            self.acquisition is not None
            and not self.dispatch_called
            and not bool(execution_result.get("remote_mutation_observed"))
        ):
            status = "authoritative_abort"
        else:
            return None
        material: dict[str, Any] = {
            "schema_version": 1,
            "kind": "grabowski_captain_operator_lease_terminal_evidence",
            "status": status,
            "guard_owner_id": self.owner_id,
            "dispatch_called": self.dispatch_called,
            "execution_invoked": bool(execution_result.get("execution_invoked")),
            "verification_passed": execution_result.get("verification_passed") is True,
            "observed_at_unix_ns": int(self.receipt["completed_at_unix_ns"]),
        }
        return {**material, "terminal_evidence_sha256": _sha256_json(material)}

    def finalize(self, execution_result: dict[str, Any]) -> None:
        resources = self.resource_authority

        self.receipt["completed_at_unix_ns"] = time.time_ns()
        cleanup_required = self.acquisition is not None and self.owner_id is not None
        cleanup_passed = True
        cleanup_error: str | None = None
        self.receipt["external_merge_observed"] = bool(
            execution_result.get("remote_mutation_observed") and not self.dispatch_called
        )
        if self.receipt["external_merge_observed"]:
            reconciliation = {
                "schema_version": 1,
                "kind": "grabowski_external_merge_reconciliation",
                "external_merge_observed": True,
                "dispatch_called": self.dispatch_called,
                "duplicate_dispatch_prevented": not self.dispatch_called,
                "does_not_establish": [
                    "identity_of_external_merger",
                    "review_or_ci_completeness",
                    "absence_of_external_side_effects",
                ],
            }
            self.receipt["external_merge_reconciliation"] = reconciliation
            execution_result["external_merge_reconciliation"] = reconciliation
        self.receipt["merge_command_returncode"] = execution_result.get("merge_returncode")
        self.receipt["post_merge_verification_passed"] = execution_result.get("verification_passed") is True
        if self.acquisition is not None and self.owner_id is not None:
            cleanup_failures: list[str] = []
            release_failed = False
            delegated_operator_owner = self.acquisition.get(
                "delegated_operator_lease_owner_id"
            )
            if delegated_operator_owner is not None:
                terminal_evidence = self._delegated_operator_terminal_evidence(
                    execution_result
                )
                if terminal_evidence is None:
                    retained_keys = self.acquisition.get(
                        "delegated_operator_resource_keys", []
                    )
                    self.receipt["delegated_operator_lease_convergence"] = {
                        "schema_version": 1,
                        "kind": "grabowski_delegated_operator_lease_convergence",
                        "owner_id_sha256": hashlib.sha256(
                            str(delegated_operator_owner).encode("utf-8")
                        ).hexdigest(),
                        "resource_keys_sha256": _sha256_json(retained_keys),
                        "lease_bindings_sha256": self.acquisition.get(
                            "delegated_operator_lease_bindings_sha256"
                        ),
                        "status": "retained_missing_terminal_evidence",
                        "released_count": 0,
                        "retained_count": len(retained_keys),
                        "does_not_establish": [
                            "terminal_success",
                            "permission_to_release_changed_lease",
                            "permission_to_release_foreign_lease",
                        ],
                    }
                else:
                    self.receipt["delegated_operator_terminal_evidence"] = (
                        terminal_evidence
                    )
                    try:
                        convergence = resources.reconcile_delegated_operator_leases(
                            str(delegated_operator_owner),
                            self.acquisition.get(
                                "delegated_operator_lease_snapshots", []
                            ),
                            expected_lease_bindings_sha256=str(
                                self.acquisition.get(
                                    "delegated_operator_lease_bindings_sha256", ""
                                )
                            ),
                            delegation_sha256=str(
                                self.acquisition.get(
                                    "delegated_operator_delegation_sha256", ""
                                )
                            ),
                            authority_resource_key=str(
                                self.acquisition.get(
                                    "delegated_operator_authority_key", ""
                                )
                            ),
                            terminal_source=terminal_evidence,
                        )
                        self.receipt["delegated_operator_lease_convergence"] = (
                            convergence
                        )
                    except Exception as exc:
                        cleanup_failures.append(
                            "delegated Operator lease convergence failed"
                        )
                        self.receipt[
                            "delegated_operator_lease_convergence_error"
                        ] = f"{type(exc).__name__}:{exc}"

            released: dict[str, Any] | None = None
            try:
                released = resources.release_resources(
                    self.owner_id, self.held_resource_keys, force=False
                )
                self.receipt["release"] = released
                released_keys = sorted(
                    item["resource_key"] for item in released.get("released", [])
                )
                if released_keys != self.held_resource_keys:
                    cleanup_failures.append("merge lease guard release incomplete")
            except Exception as exc:
                release_failed = True
                cleanup_failures.append("merge lease guard release failed")
                self.receipt["release_error"] = f"{type(exc).__name__}:{exc}"

            delegated_task_id = self.acquisition.get("delegated_task_id")
            if delegated_task_id is not None:
                try:
                    adoption_release = resources.release_task_authority_adoption(
                        self.owner_id, delegated_task_id
                    )
                    self.receipt["task_authority_adoption_release"] = adoption_release
                    if adoption_release.get("released") is not True:
                        cleanup_failures.append(
                            "merge task authority adoption release incomplete"
                        )
                except Exception as exc:
                    release_failed = True
                    cleanup_failures.append(
                        "merge task authority adoption release failed"
                    )
                    self.receipt["task_authority_adoption_release_error"] = (
                        f"{type(exc).__name__}:{exc}"
                    )

            if cleanup_failures:
                cleanup_passed = False
                cleanup_error = "; ".join(cleanup_failures)
                self.receipt["status"] = (
                    "guard_release_failed" if release_failed else "guard_release_incomplete"
                )
                self.receipt["contract_satisfied"] = False
            elif self.receipt["status"] == "guard_acquired":
                self.receipt["status"] = "completed"
            else:
                self.receipt["status"] = self.receipt["status"] + "_released"
        queue_reconciliation = self.receipt.get("dispatch_merge_queue_reconciliation")
        guarded_queue_reconciled = (
            isinstance(queue_reconciliation, dict)
            and queue_reconciliation.get("status") == "scheduled"
            and execution_result.get("verification_passed") is True
            and execution_result.get("merge_queued") is True
            and execution_result.get("duplicate_dispatch_prevented") is True
        )
        guarded_queue_blocked = (
            isinstance(queue_reconciliation, dict)
            and queue_reconciliation.get("status") == "blocked"
        )
        if (
            not self.dispatch_called
            and self.receipt["status"] != "not_reached"
            and not guarded_queue_reconciled
        ):
            execution_result["execution_invoked"] = False
            execution_result["execution_attempted"] = False
            execution_result["command_returned"] = False
            execution_result["merge_dispatch_blocked_by_lease_guard"] = True
            if self.receipt["external_merge_observed"]:
                execution_result["verification_error"] = (
                    "external_merge_observed_after_merge_guard_block"
                )
                execution_result["post_verify_errors"] = [
                    "external_merge_observed_after_merge_guard_block"
                ]
            elif guarded_queue_blocked:
                queue_errors = [
                    str(item)
                    for item in self.receipt.get("errors", [])
                    if isinstance(item, str) and item
                ] or ["merge_queue_requires_server_enforced_base_update_guard"]
                execution_result.setdefault(
                    "verification_error", "; ".join(queue_errors)
                )
                execution_result["post_verify_errors"] = queue_errors
            else:
                execution_result["verification_error"] = (
                    "merge_dispatch_blocked_by_lease_guard"
                )
                execution_result["post_verify_errors"] = [
                    "merge_dispatch_blocked_by_lease_guard"
                ]
        execution_result["merge_guard_cleanup_required"] = cleanup_required
        execution_result["merge_guard_cleanup_passed"] = cleanup_passed
        if cleanup_error is not None:
            execution_result["merge_guard_cleanup_error"] = cleanup_error
            operational_errors = list(execution_result.get("operational_errors", []))
            operational_errors.append(cleanup_error)
            execution_result["operational_errors"] = operational_errors
        self.receipt["cleanup_required"] = cleanup_required
        self.receipt["cleanup_passed"] = cleanup_passed
        if cleanup_error is not None:
            self.receipt["cleanup_error"] = cleanup_error
        receipt_material = dict(self.receipt)
        self.receipt["receipt_sha256"] = _sha256_json(receipt_material)
        execution_result["merge_lease_guard"] = self.receipt
