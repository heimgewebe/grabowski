from __future__ import annotations

from pathlib import Path
import re
from typing import Any


_REST_PULL_MERGE_RE = re.compile(
    r"repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pulls/[1-9][0-9]*/merge\Z"
)


def github_merge_bypass_reason(arguments: Any) -> str | None:
    """Classify direct GitHub pull-request merge dispatch arguments.

    This is intentionally narrow and deterministic.  It recognizes the public
    GitHub CLI merge command and equivalent direct REST/GraphQL merge endpoints.
    It does not claim complete detection of arbitrary indirect execution.
    """
    if not isinstance(arguments, list) or not all(isinstance(item, str) for item in arguments):
        return None
    index = 0
    while index < len(arguments):
        token = arguments[index]
        if token in {"--hostname", "--repo", "-R"}:
            index += 2
            continue
        if token.startswith("--hostname=") or token.startswith("--repo="):
            index += 1
            continue
        break
    command = arguments[index:]
    if command[:2] == ["pr", "merge"]:
        return "direct_pr_merge"
    if command[:1] != ["api"]:
        return None
    for token in command[1:]:
        endpoint = token.lstrip("/")
        if _REST_PULL_MERGE_RE.fullmatch(endpoint) is not None:
            return "rest_pull_merge"
        if "mergePullRequest" in token:
            return "graphql_pull_merge"
    return None


def direct_merge_bypass_reason(argv: Any) -> str | None:
    """Classify direct ``gh`` merge dispatch in an argv command.

    Absolute executable paths are supported through basename normalization.
    """
    if not isinstance(argv, list) or not argv or not isinstance(argv[0], str):
        return None
    if Path(argv[0]).name != "gh":
        return None
    return github_merge_bypass_reason(argv[1:])

_REST_SOURCE_WRITE_RE = re.compile(
    # gh api expands repository placeholders before dispatch. Match repository
    # path segments rather than assuming they are already literal names.
    r"repos/[^/?#]+/[^/?#]+/(?:contents(?:/[^?]*)?|git/(?:refs|ref)(?:/[^?]*)?)(?:\?.*)?\Z"
)
_GRAPHQL_SOURCE_WRITE_RE = re.compile(r"\b(?:createCommitOnBranch|createRef|updateRef|deleteRef)\b")


def github_source_write_bypass_reason(arguments: Any) -> str | None:
    """Identify unbound source publication through the generic GitHub CLI.

    Ordinary PR/issue metadata and explicit read operations are not source
    publication. Opaque GraphQL request bodies cannot establish a read-only
    or non-source operation. Native branch-publish is the source writer path.
    This classifier is not a general sandbox for arbitrary indirect execution.
    """
    if not isinstance(arguments, list) or not all(isinstance(item, str) for item in arguments):
        return None
    index = 0
    while index < len(arguments):
        token = arguments[index]
        if token in {"--hostname", "--repo", "-R"}:
            index += 2
            continue
        if token.startswith(("--hostname=", "--repo=")):
            index += 1
            continue
        break
    command = arguments[index:]
    if command[:1] != ["api"]:
        return None
    rest = command[1:]
    if any(token.lstrip("/") == "graphql" for token in rest):
        if any(_GRAPHQL_SOURCE_WRITE_RE.search(token) for token in rest):
            return "graphql_source_write"
        if any(token == "--input" or token.startswith("--input=")
               or token.startswith("query=@") or token.startswith("-Fquery=@")
               or token.startswith("--field=query=@") for token in rest):
            return "opaque_graphql_source_authority"
    if any(_REST_SOURCE_WRITE_RE.fullmatch(token.lstrip("/")) for token in rest):
        method = None
        for i, token in enumerate(rest):
            if token in {"--method", "-X"} and i + 1 < len(rest):
                method = rest[i + 1].upper()
            elif token.startswith("--method="):
                method = token.split("=", 1)[1].upper()
            elif token.startswith("-X") and len(token) > 2:
                method = token[2:].upper()
        has_body = any(token in {"-f", "-F", "--field", "--raw-field", "--input"}
                       or token.startswith(("--input=", "--field=", "--raw-field=", "-f", "-F"))
                       for token in rest)
        if method not in {"GET", "HEAD"} and (method is not None or has_body):
            return "rest_source_write"
    return None


def direct_source_write_bypass_reason(argv: Any) -> str | None:
    if not isinstance(argv, list) or not argv or not isinstance(argv[0], str):
        return None
    if Path(argv[0]).name != "gh":
        return None
    return github_source_write_bypass_reason(argv[1:])
