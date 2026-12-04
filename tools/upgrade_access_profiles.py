#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "config" / "access.trusted-owner.example.json"
MAX_POLICY_BYTES = 4 * 1024 * 1024


def _identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _read_descriptor(descriptor: int, *, max_bytes: int) -> bytes:
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = max_bytes + 1
    while remaining:
        chunk = os.read(descriptor, min(64 * 1024, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    payload = b"".join(chunks)
    if len(payload) > max_bytes:
        raise ValueError("policy exceeds maximum size")
    return payload


def _open_locked_policy(path: Path) -> tuple[int, bytes, tuple[int, ...]]:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        opened = os.fstat(descriptor)
        linked = path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(linked.st_mode)
            or _identity(opened) != _identity(linked)
            or opened.st_nlink != 1
            or stat.S_IMODE(opened.st_mode) not in {0o400, 0o600}
            or opened.st_size > MAX_POLICY_BYTES
        ):
            raise ValueError("policy must be one private regular file")
        payload = _read_descriptor(descriptor, max_bytes=MAX_POLICY_BYTES)
        after = os.fstat(descriptor)
        rebound = path.lstat()
        if _identity(opened) != _identity(after) or _identity(opened) != _identity(rebound):
            raise ValueError("policy changed while reading")
        return descriptor, payload, _identity(opened)
    except Exception:
        os.close(descriptor)
        raise


def _load_json_object(payload: bytes, *, label: str) -> dict[str, Any]:
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} is invalid JSON") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _read_bound_template(path: Path) -> tuple[bytes, str]:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        linked = path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(linked.st_mode)
            or _identity(opened) != _identity(linked)
            or opened.st_nlink != 1
            or opened.st_size > MAX_POLICY_BYTES
        ):
            raise ValueError("template must be one stable regular file")
        payload = _read_descriptor(descriptor, max_bytes=MAX_POLICY_BYTES)
        after = os.fstat(descriptor)
        rebound = path.lstat()
        if _identity(opened) != _identity(after) or _identity(opened) != _identity(rebound):
            raise ValueError("template changed while reading")
        return payload, _sha256_bytes(payload)
    finally:
        os.close(descriptor)


def _browser_profile_roots_for_convergence(
    template: dict[str, Any],
    template_trusted_owner: dict[str, Any],
) -> list[str]:
    top_level = template.get("browser_profile_roots")
    trusted = template_trusted_owner.get("browser_profile_roots")
    for label, value in (
        ("template browser_profile_roots", top_level),
        ("template trusted-owner browser_profile_roots", trusted),
    ):
        if (
            not isinstance(value, list)
            or not value
            or not all(isinstance(item, str) and item for item in value)
            or len(value) != len(set(value))
        ):
            raise ValueError(f"{label} must be a non-empty unique string list")
    if top_level != trusted:
        raise ValueError(
            "template top-level and trusted-owner browser_profile_roots must match"
        )
    return copy.deepcopy(top_level)


def upgraded(
    policy: dict[str, Any],
    template: dict[str, Any],
    *,
    converge_browser_profile_roots: bool = False,
) -> dict[str, Any]:
    if policy.get("version") != 2:
        raise ValueError("only version 2 policies are supported")
    profiles = policy.get("profiles")
    if not isinstance(profiles, dict):
        raise ValueError("policy profiles are invalid")
    trusted_owner = profiles.get("trusted-owner")
    if not isinstance(trusted_owner, dict):
        raise ValueError("policy must contain a valid trusted-owner profile")

    template_profiles = template.get("profiles")
    if not isinstance(template_profiles, dict):
        raise ValueError("template profiles are invalid")
    observe = template_profiles.get("observe")
    maintain = template_profiles.get("maintain")
    failover_mutate = template_profiles.get("failover-mutate")
    template_trusted_owner = template_profiles.get("trusted-owner")
    if (
        not isinstance(observe, dict)
        or not isinstance(maintain, dict)
        or not isinstance(failover_mutate, dict)
        or not isinstance(template_trusted_owner, dict)
    ):
        raise ValueError(
            "template must contain valid observe, maintain, failover-mutate and trusted-owner profiles"
        )

    managed_browser_roots = (
        _browser_profile_roots_for_convergence(template, template_trusted_owner)
        if converge_browser_profile_roots
        else None
    )

    trusted_capabilities = trusted_owner.get("capabilities")
    template_trusted_capabilities = template_trusted_owner.get("capabilities")
    if not isinstance(trusted_capabilities, list) or not all(
        isinstance(item, str) and item for item in trusted_capabilities
    ):
        raise ValueError("trusted-owner capabilities are invalid")
    if not isinstance(template_trusted_capabilities, list) or (
        "bureau_mutation" not in template_trusted_capabilities
    ):
        raise ValueError("template trusted-owner must define bureau_mutation")
    failover_capabilities = failover_mutate.get("capabilities")
    expected_failover_capabilities = {
        "file_read", "audit_verify", "audit_read", "bureau_mutation",
        "maulwurf_recovery_control", "resource_lease", "process_inspect", "port_inspect",
    }
    if failover_mutate.get("trusted_owner") is not False:
        raise ValueError("template failover-mutate must disable trusted_owner")
    if (
        not isinstance(failover_capabilities, list)
        or set(failover_capabilities) != expected_failover_capabilities
        or len(failover_capabilities) != len(expected_failover_capabilities)
    ):
        raise ValueError("template failover-mutate capabilities are not the fixed G6.5 contract")
    upgraded_trusted_owner = copy.deepcopy(trusted_owner)
    if managed_browser_roots is not None:
        upgraded_trusted_owner["browser_profile_roots"] = copy.deepcopy(
            managed_browser_roots
        )
    upgraded_trusted_capabilities = upgraded_trusted_owner["capabilities"]
    if "terminal_execute" in upgraded_trusted_capabilities:
        # Preserve trusted-owner compatibility while adding only narrow typed
        # capabilities that replace older coarse authority.
        for capability in ("bureau_mutation", "maulwurf_recovery_control"):
            if capability not in upgraded_trusted_capabilities:
                upgraded_trusted_capabilities.append(capability)

    active_profile = policy.get("active_profile", "trusted-owner")
    if not isinstance(active_profile, str):
        raise ValueError("active profile is invalid")

    policy_definitions = policy.get("capability_definitions")
    template_definitions = template.get("capability_definitions")
    if policy_definitions is not None and not isinstance(policy_definitions, dict):
        raise ValueError("policy capability definitions are invalid")
    if template_definitions is not None and not isinstance(template_definitions, dict):
        raise ValueError("template capability definitions are invalid")

    result = copy.deepcopy(policy)
    if managed_browser_roots is not None:
        result["browser_profile_roots"] = copy.deepcopy(managed_browser_roots)
    if isinstance(template_definitions, dict):
        merged_definitions = copy.deepcopy(policy_definitions or {})
        for capability, description in template_definitions.items():
            if capability not in merged_definitions:
                merged_definitions[capability] = copy.deepcopy(description)
        result["capability_definitions"] = merged_definitions
    result["profiles"] = {
        "observe": copy.deepcopy(observe),
        "maintain": copy.deepcopy(maintain),
        "failover-mutate": copy.deepcopy(failover_mutate),
        "trusted-owner": upgraded_trusted_owner,
    }
    result["active_profile"] = active_profile
    if active_profile not in result["profiles"]:
        raise ValueError("active profile would be lost")
    expected_trusted_owner = copy.deepcopy(trusted_owner)
    if managed_browser_roots is not None:
        expected_trusted_owner["browser_profile_roots"] = copy.deepcopy(
            managed_browser_roots
        )
    expected_capabilities = expected_trusted_owner["capabilities"]
    if "terminal_execute" in expected_capabilities:
        for capability in ("bureau_mutation", "maulwurf_recovery_control"):
            if capability not in expected_capabilities:
                expected_capabilities.append(capability)
    if result["profiles"]["trusted-owner"] != expected_trusted_owner:
        raise ValueError("trusted-owner authority changed beyond typed compatibility split")
    return result


def converge_owner_friction_record(
    policy: dict[str, Any], template: dict[str, Any]
) -> dict[str, Any]:
    """Explicit, single-capability correction of an existing owner profile.

    Preserve custom profiles and all other policy fields. Never activate a
    different profile or remove an explicit denial. The caller must use the
    reviewed, hash-bound apply path; ordinary upgrades do not add this grant.
    """
    capability = "friction_record"
    if (
        policy.get("version") != 2
        or policy.get("mode") != "trusted-owner"
        or policy.get("active_profile") != "trusted-owner"
        or policy.get("trusted_owner") is not True
    ):
        raise ValueError("friction convergence requires active trusted-owner policy")
    forbidden = policy.get("forbidden_capabilities")
    if (
        not isinstance(forbidden, list)
        or not all(isinstance(item, str) for item in forbidden)
        or set(forbidden) & {capability, "terminal_execute", "audit_read"}
    ):
        raise ValueError("friction capability forbidden or denial policy invalid")
    profiles = policy.get("profiles")
    owner = profiles.get("trusted-owner") if isinstance(profiles, dict) else None
    caps = owner.get("capabilities") if isinstance(owner, dict) else None
    if (
        not isinstance(owner, dict)
        or owner.get("trusted_owner") is not True
        or not isinstance(caps, list)
        or not all(isinstance(item, str) for item in caps)
        or len(caps) != len(set(caps))
        or not {"terminal_execute", "audit_read"}.issubset(caps)
    ):
        raise ValueError("friction convergence requires existing owner authority")
    template_profiles = template.get("profiles")
    template_owner = (
        template_profiles.get("trusted-owner")
        if isinstance(template_profiles, dict) else None
    )
    template_caps = (
        template_owner.get("capabilities") if isinstance(template_owner, dict) else None
    )
    definitions = template.get("capability_definitions")
    description = definitions.get(capability) if isinstance(definitions, dict) else None
    if (
        not isinstance(template_owner, dict)
        or template_owner.get("trusted_owner") is not True
        or not isinstance(template_caps, list)
        or capability not in template_caps
        or capability in template.get("forbidden_capabilities", [])
        or not isinstance(description, str)
        or not description
    ):
        raise ValueError("template must explicitly define and grant owner friction capability")
    local_definitions = policy.get("capability_definitions")
    if not isinstance(local_definitions, dict):
        raise ValueError("policy capability definitions are invalid")
    result = copy.deepcopy(policy)
    result["capability_definitions"].setdefault(capability, description)
    result_caps = result["profiles"]["trusted-owner"]["capabilities"]
    if capability not in result_caps:
        result_caps.append(capability)
    return result


def _atomic_replace(
    path: Path,
    payload: bytes,
    *,
    descriptor: int,
    expected_identity: tuple[int, ...],
    expected_sha256: str,
) -> None:
    parent = path.parent
    parent_metadata = parent.lstat()
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode):
        raise ValueError("policy parent must be a non-symlink directory")

    current = path.lstat()
    current_payload = _read_descriptor(descriptor, max_bytes=MAX_POLICY_BYTES)
    current_descriptor_metadata = os.fstat(descriptor)
    if (
        _identity(current) != expected_identity
        or _identity(current_descriptor_metadata) != expected_identity
        or _sha256_bytes(current_payload) != expected_sha256
    ):
        raise ValueError("policy changed before atomic replace")

    temporary_descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=parent
    )
    try:
        with os.fdopen(temporary_descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        temporary_metadata = os.lstat(temporary)
        if (
            not stat.S_ISREG(temporary_metadata.st_mode)
            or stat.S_IMODE(temporary_metadata.st_mode) != 0o600
            or temporary_metadata.st_nlink != 1
        ):
            raise ValueError("temporary policy file is unsafe")

        final_current = path.lstat()
        final_descriptor_metadata = os.fstat(descriptor)
        if (
            _identity(final_current) != expected_identity
            or _identity(final_descriptor_metadata) != expected_identity
        ):
            raise ValueError("policy identity drifted before atomic replace")
        os.replace(temporary, path)
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        published = path.lstat()
        if (
            not stat.S_ISREG(published.st_mode)
            or stat.S_IMODE(published.st_mode) != 0o600
            or published.st_nlink != 1
        ):
            raise ValueError("published policy file is unsafe")
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("policy", type=Path)
    parser.add_argument("--expected-sha256")
    parser.add_argument("--expected-template-sha256")
    convergence = parser.add_mutually_exclusive_group()
    convergence.add_argument(
        "--converge-browser-profile-roots",
        action="store_true",
        help=(
            "replace only top-level and trusted-owner browser_profile_roots "
            "with the matching trusted-owner template roots"
        ),
    )
    convergence.add_argument(
        "--converge-owner-friction-record",
        action="store_true",
        help="explicitly correct only the existing trusted-owner friction grant",
    )
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    path = Path(os.path.abspath(os.fspath(args.policy.expanduser())))
    descriptor: int | None = None
    try:
        descriptor, policy_bytes, policy_identity = _open_locked_policy(path)
        before = _sha256_bytes(policy_bytes)
        if args.expected_sha256 and before != args.expected_sha256:
            raise SystemExit("policy SHA-256 precondition failed")

        policy = _load_json_object(policy_bytes, label="policy")
        template_bytes, template_sha256 = _read_bound_template(TEMPLATE)
        if (
            args.expected_template_sha256
            and template_sha256 != args.expected_template_sha256
        ):
            raise SystemExit("template SHA-256 precondition failed")
        if args.apply and args.converge_browser_profile_roots:
            if not args.expected_sha256:
                raise SystemExit(
                    "browser profile root convergence apply requires "
                    "--expected-sha256 from the reviewed dry-run"
                )
            if not args.expected_template_sha256:
                raise SystemExit(
                    "browser profile root convergence apply requires "
                    "--expected-template-sha256 from the reviewed dry-run"
                )
        template = _load_json_object(template_bytes, label="template")
        if args.converge_owner_friction_record:
            if args.apply and (not args.expected_sha256 or not args.expected_template_sha256):
                raise SystemExit(
                    "owner friction convergence apply requires --expected-sha256 "
                    "and --expected-template-sha256 from the reviewed dry-run"
                )
            result = converge_owner_friction_record(policy, template)
        else:
            baseline = upgraded(policy, template)
            if args.converge_browser_profile_roots and baseline != policy:
                raise SystemExit(
                    "browser profile root convergence requires the access-profile "
                    "baseline to be current; run/review the normal profile upgrade separately"
                )
            result = (
                upgraded(policy, template, converge_browser_profile_roots=True)
                if args.converge_browser_profile_roots
                else baseline
            )
        encoded = (
            json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        after = _sha256_bytes(encoded)
        if args.apply and before != after:
            _atomic_replace(
                path,
                encoded,
                descriptor=descriptor,
                expected_identity=policy_identity,
                expected_sha256=before,
            )
        print(json.dumps({
            "schema_version": 1,
            "path": str(path),
            "applied": bool(args.apply and before != after),
            "changed": before != after,
            "before_sha256": before,
            "after_sha256": after,
            "template_sha256": template_sha256,
            "active_profile": result["active_profile"],
            "profiles": sorted(result["profiles"]),
            "browser_profile_roots_converged": bool(
                args.converge_browser_profile_roots
            ),
            "browser_profile_roots_changed": (
                policy.get("browser_profile_roots")
                != result.get("browser_profile_roots")
            ),
            "owner_friction_record_converged": bool(args.converge_owner_friction_record),
            "does_not_establish": [
                "client_tool_snapshot_refresh",
                "new_action_authority",
            ],
        }, sort_keys=True))
        return 0
    finally:
        if descriptor is not None:
            os.close(descriptor)


if __name__ == "__main__":
    raise SystemExit(main())
