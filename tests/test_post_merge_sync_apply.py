from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class _FakeFastMCP:
    def __init__(self, *args: object, **kwargs: object) -> None:
        del args, kwargs

    def tool(self, *args: object, **kwargs: object):
        del args, kwargs
        return lambda function: function


class _FakeToolAnnotations:
    def __init__(self, **kwargs: object) -> None:
        self.values = kwargs


if "mcp" not in sys.modules:
    fake_mcp = types.ModuleType("mcp")
    fake_server = types.ModuleType("mcp.server")
    fake_fastmcp = types.ModuleType("mcp.server.fastmcp")
    fake_types = types.ModuleType("mcp.types")
    fake_fastmcp.FastMCP = _FakeFastMCP
    fake_types.ToolAnnotations = _FakeToolAnnotations
    sys.modules["mcp"] = fake_mcp
    sys.modules["mcp.server"] = fake_server
    sys.modules["mcp.server.fastmcp"] = fake_fastmcp
    sys.modules["mcp.types"] = fake_types


import grabowski_post_merge_sync_apply as sync_apply  # noqa: E402
import grabowski_physical_checkout as physical_checkout  # noqa: E402


def git(repo: Path, argv: list[str]) -> dict[str, object]:
    completed = subprocess.run(
        ["git", "-C", str(repo), *argv],
        text=True,
        capture_output=True,
        check=False,
    )
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout.rstrip("\n"),
        "stderr": completed.stderr.rstrip("\n"),
    }


def git_stdout(repo: Path, *argv: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *argv],
        text=True,
        capture_output=True,
        check=True,
    )
    return completed.stdout.strip()


class LeaseHarness:
    def __init__(self, *, acquire_effect=None) -> None:
        self.acquire_effect = acquire_effect
        self.live: dict[str, dict[str, object]] = {}
        self.acquire_calls = 0
        self.work_admission_modes: list[str] = []
        self.metadatas: list[dict[str, object] | None] = []
        self.release_calls = 0
        self.release_expected_leases: list[dict[str, object]] | None = None

    def acquire(
        self,
        owner_id: str,
        resource_keys: list[str],
        *,
        purpose: str,
        ttl_seconds: int,
        metadata: dict[str, object] | None = None,
        _work_admission_mode: str = "normal",
    ) -> dict[str, object]:
        self.acquire_calls += 1
        self.work_admission_modes.append(_work_admission_mode)
        self.metadatas.append(metadata)
        if self.acquire_effect is not None:
            self.acquire_effect()
        leases = []
        for key in resource_keys:
            lease = {
                "resource_key": key,
                "owner_id": owner_id,
                "purpose": purpose,
                "acquired_at_unix": 1,
                "updated_at_unix": 1,
                "expires_at_unix": 1 + ttl_seconds,
                "metadata_sha256": "a" * 64,
                "reclaimed_from_owner": None,
            }
            self.live[key] = lease
            leases.append(lease)
        return {"leases": leases}

    def inspect(self, resource_keys: list[str]) -> dict[str, dict[str, object]]:
        return {key: dict(self.live[key]) for key in resource_keys if key in self.live}

    def release(
        self,
        owner_id: str,
        resource_keys: list[str],
        *,
        expected_leases: list[dict[str, object]] | None = None,
        force: bool = False,
    ) -> dict[str, object]:
        self.release_expected_leases = expected_leases
        del force
        self.release_calls += 1
        released = []
        for key in resource_keys:
            lease = self.live.get(key)
            if lease is not None and lease["owner_id"] == owner_id:
                released.append(lease)
                self.live.pop(key, None)
        return {"released": released}



class ConcurrentLeaseHarness(LeaseHarness):
    def __init__(self) -> None:
        super().__init__()
        self.owner_ids: list[str] = []
        self.on_first_acquire = None
        self.nested_result: dict[str, object] | None = None

    def acquire(
        self,
        owner_id: str,
        resource_keys: list[str],
        *,
        purpose: str,
        ttl_seconds: int,
        metadata: dict[str, object] | None = None,
        _work_admission_mode: str = "normal",
    ) -> dict[str, object]:
        self.acquire_calls += 1
        self.work_admission_modes.append(_work_admission_mode)
        self.metadatas.append(metadata)
        self.owner_ids.append(owner_id)
        if self.live:
            live_owners = {
                str(item["owner_id"])
                for item in self.live.values()
            }
            if live_owners != {owner_id}:
                raise RuntimeError("resource conflict")
            return {
                "leases": [
                    dict(self.live[key])
                    for key in resource_keys
                ]
            }

        leases = []
        for key in resource_keys:
            lease = {
                "resource_key": key,
                "owner_id": owner_id,
                "purpose": purpose,
                "acquired_at_unix": 1,
                "updated_at_unix": 1,
                "expires_at_unix": 1 + ttl_seconds,
                "metadata_sha256": "a" * 64,
                "reclaimed_from_owner": None,
            }
            self.live[key] = lease
            leases.append(lease)

        callback = self.on_first_acquire
        self.on_first_acquire = None
        if callback is not None:
            self.nested_result = callback()
        return {"leases": leases}




class ExactConflictLeaseHarness(LeaseHarness):
    """Conflict only when two owners request at least one identical resource key."""

    def acquire(
        self,
        owner_id: str,
        resource_keys: list[str],
        *,
        purpose: str,
        ttl_seconds: int,
        metadata: dict[str, object] | None = None,
        _work_admission_mode: str = "normal",
    ) -> dict[str, object]:
        self.acquire_calls += 1
        self.work_admission_modes.append(_work_admission_mode)
        self.metadatas.append(metadata)
        for key in resource_keys:
            existing = self.live.get(key)
            if existing is not None and existing["owner_id"] != owner_id:
                raise RuntimeError(f"resource conflict: {key}")
        leases = []
        for key in resource_keys:
            lease = {
                "resource_key": key,
                "owner_id": owner_id,
                "purpose": purpose,
                "acquired_at_unix": 1,
                "updated_at_unix": 1,
                "expires_at_unix": 1 + ttl_seconds,
                "metadata_sha256": "a" * 64,
                "reclaimed_from_owner": None,
            }
            self.live[key] = lease
            leases.append(lease)
        return {"leases": leases}


@contextmanager
def patched_leases(harness: LeaseHarness):
    with (
        patch.object(sync_apply.resources, "acquire_resources", harness.acquire),
        patch.object(sync_apply.resources, "inspect_resources", harness.inspect),
        patch.object(sync_apply.resources, "release_resources", harness.release),
    ):
        yield


class PostMergeSyncApplyTests(unittest.TestCase):
    def fixture(self, root: Path) -> tuple[Path, Path, str, str]:
        remote = root / "remote.git"
        repo = root / "repo"
        subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.name", "Grabowski Test"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "grabowski@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "core.hooksPath", "/dev/null"],
            check=True,
        )
        (repo / "state.txt").write_text("base\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "state.txt"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True
        )
        base = git_stdout(repo, "rev-parse", "HEAD")
        subprocess.run(
            ["git", "-C", str(repo), "remote", "add", "origin", str(remote)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "push", "-q", "-u", "origin", "main"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "switch", "-q", "-c", "publisher"],
            check=True,
        )
        (repo / "state.txt").write_text("remote\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-q", "-am", "remote update"],
            check=True,
        )
        remote_head = git_stdout(repo, "rev-parse", "HEAD")
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "push",
                "-q",
                "origin",
                f"{remote_head}:refs/heads/main",
            ],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "switch", "-q", "main"], check=True
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "update-ref",
                "refs/remotes/origin/main",
                base,
            ],
            check=True,
        )
        self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
        self.assertEqual("", git_stdout(repo, "status", "--porcelain"))
        return repo, remote, base, remote_head

    def fixture_remote_object_absent(
        self, root: Path
    ) -> tuple[Path, Path, str, str]:
        remote = root / "remote.git"
        repo = root / "repo"
        publisher = root / "publisher"
        subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.name", "Grabowski Test"],
            check=True,
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "config",
                "user.email",
                "grabowski@example.invalid",
            ],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "core.hooksPath", "/dev/null"],
            check=True,
        )
        (repo / "state.txt").write_text("base\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "state.txt"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True
        )
        base = git_stdout(repo, "rev-parse", "HEAD")
        subprocess.run(
            ["git", "-C", str(repo), "remote", "add", "origin", str(remote)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "push", "-q", "-u", "origin", "main"],
            check=True,
        )
        subprocess.run(
            ["git", "clone", "-q", "-b", "main", str(remote), str(publisher)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(publisher), "config", "user.name", "Publisher"],
            check=True,
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(publisher),
                "config",
                "user.email",
                "publisher@example.invalid",
            ],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(publisher), "config", "core.hooksPath", "/dev/null"],
            check=True,
        )
        (publisher / "state.txt").write_text("remote\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(publisher), "commit", "-q", "-am", "remote update"],
            check=True,
        )
        remote_head = git_stdout(publisher, "rev-parse", "HEAD")
        subprocess.run(
            ["git", "-C", str(publisher), "push", "-q", "origin", "main"],
            check=True,
        )
        self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
        self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/remotes/origin/main"))
        missing = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "cat-file",
                "-e",
                f"{remote_head}^{{commit}}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertNotEqual(0, missing.returncode)
        self.assertEqual("", git_stdout(repo, "status", "--porcelain"))
        return repo, remote, base, remote_head

    def remote_reader(self, remote: Path):
        def read(_stage: str, _effect_started: bool) -> str:
            output = subprocess.check_output(
                [
                    "git",
                    "ls-remote",
                    "--heads",
                    str(remote),
                    "refs/heads/main",
                ],
                text=True,
            ).strip()
            return output.split()[0]

        return read

    @staticmethod
    def pinned(remote: Path):
        def factory(_remote_target: str) -> tuple[str, str]:
            return str(remote), "advice.detachedHead=false"

        return factory

    def apply(
        self,
        repo: Path,
        remote: Path,
        local_head: str,
        remote_head: str,
        *,
        runner=git,
        remote_reader=None,
    ) -> dict[str, object]:
        physical = physical_checkout.capture_physical_checkout_identity(repo)
        return sync_apply.apply(
            repo=repo,
            target_branch="main",
            expected_local_head=local_head,
            expected_remote_head=remote_head,
            expected_physical_identity_sha256=physical["physical_identity_sha256"],
            remote="origin",
            remote_target=str(remote),
            confirmation=sync_apply.CONFIRMATION,
            runner=runner,
            remote_head_reader=remote_reader or self.remote_reader(remote),
            pinned_target_factory=self.pinned(remote),
        )

    def test_physical_identity_mismatch_blocks_before_leases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            expected = physical_checkout.capture_physical_checkout_identity(repo)
            leases = LeaseHarness()
            changed = {**expected, "physical_identity_sha256": "0" * 64}
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "capture_physical_checkout_identity",
                    return_value=changed,
                ),
            ):
                result = sync_apply.apply(
                    repo=repo,
                    target_branch="main",
                    expected_local_head=base,
                    expected_remote_head=target,
                    expected_physical_identity_sha256=expected[
                        "physical_identity_sha256"
                    ],
                    remote="origin",
                    remote_target=str(remote),
                    confirmation=sync_apply.CONFIRMATION,
                    runner=git,
                    remote_head_reader=self.remote_reader(remote),
                    pinned_target_factory=self.pinned(remote),
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("physical_checkout_identity_mismatch", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertEqual(0, leases.acquire_calls)

    def test_early_block_after_physical_identity_preserves_verification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            expected = physical_checkout.capture_physical_checkout_identity(repo)
            result = sync_apply.apply(
                repo=repo,
                target_branch="main",
                expected_local_head=base,
                expected_remote_head=target,
                expected_physical_identity_sha256=expected[
                    "physical_identity_sha256"
                ],
                remote="origin",
                remote_target=str(remote),
                confirmation="wrong-confirmation",
                runner=git,
                remote_head_reader=self.remote_reader(remote),
                pinned_target_factory=self.pinned(remote),
            )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("confirmation_mismatch", result["state"])
            self.assertTrue(result["physical_identity_verified"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])

    def test_physical_identity_drift_after_lease_blocks_before_git_effect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            expected = physical_checkout.capture_physical_checkout_identity(repo)
            changed = {**expected, "physical_identity_sha256": "0" * 64}
            leases = LeaseHarness()
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "capture_physical_checkout_identity",
                    side_effect=[expected, changed],
                ),
            ):
                result = sync_apply.apply(
                    repo=repo,
                    target_branch="main",
                    expected_local_head=base,
                    expected_remote_head=target,
                    expected_physical_identity_sha256=expected[
                        "physical_identity_sha256"
                    ],
                    remote="origin",
                    remote_target=str(remote),
                    confirmation=sync_apply.CONFIRMATION,
                    runner=git,
                    remote_head_reader=self.remote_reader(remote),
                    pinned_target_factory=self.pinned(remote),
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual(
                "physical_checkout_identity_drift_after_lease",
                result["state"],
            )
            self.assertFalse(result["effect_started"])
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)

    def test_bind_physical_checkout_failure_after_lease_blocks_before_git_effect(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            expected = physical_checkout.capture_physical_checkout_identity(repo)
            leases = LeaseHarness()
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "bind_physical_checkout",
                    side_effect=physical_checkout.PhysicalCheckoutIdentityError(
                        "synthetic bind failure"
                    ),
                ),
            ):
                result = sync_apply.apply(
                    repo=repo,
                    target_branch="main",
                    expected_local_head=base,
                    expected_remote_head=target,
                    expected_physical_identity_sha256=expected[
                        "physical_identity_sha256"
                    ],
                    remote="origin",
                    remote_target=str(remote),
                    confirmation=sync_apply.CONFIRMATION,
                    runner=git,
                    remote_head_reader=self.remote_reader(remote),
                    pinned_target_factory=self.pinned(remote),
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual(
                "physical_checkout_identity_drift_after_lease",
                result["state"],
            )
            self.assertFalse(result["effect_started"])
            self.assertFalse(result.get("worktree_effect_started", False))
            self.assertFalse(result.get("branch_cas_started", False))
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)

    def test_physical_identity_drift_at_final_readback_never_reports_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            expected = physical_checkout.capture_physical_checkout_identity(repo)
            changed = {**expected, "physical_identity_sha256": "0" * 64}
            leases = LeaseHarness()
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "capture_physical_checkout_identity",
                    side_effect=[expected, expected, expected, changed],
                ),
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("physical_checkout_identity_drift_final", result["state"])
            self.assertFalse(result["physical_identity_verified"])
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["readback_required"])
            self.assertEqual(
                "authoritative physical, local and remote readback before any new intent",
                result["next_action"],
            )
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(1, leases.release_calls)

    def test_bound_checkout_close_failure_cannot_preserve_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            real_bind = physical_checkout.bind_physical_checkout

            def bind_with_failing_close(path: Path):
                inner = real_bind(path)

                class CloseFailingBound:
                    identity = inner.identity
                    effect_root = inner.effect_root
                    effect_git_dir = inner.effect_git_dir

                    def close(self) -> None:
                        inner.close()
                        raise physical_checkout.PhysicalCheckoutIdentityError(
                            "injected bound checkout close failure"
                        )

                return CloseFailingBound()

            leases = LeaseHarness()
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "bind_physical_checkout",
                    side_effect=bind_with_failing_close,
                ),
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("bound_checkout_release_failed", result["state"])
            self.assertTrue(result["bound_checkout_release_failed"])
            self.assertFalse(result["physical_identity_verified"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(1, leases.release_calls)

    def test_bound_checkout_close_failure_is_recorded_on_prior_block(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            real_bind = physical_checkout.bind_physical_checkout

            def bind_with_failing_close(path: Path):
                inner = real_bind(path)

                class CloseFailingBound:
                    identity = inner.identity
                    effect_root = inner.effect_root
                    effect_git_dir = inner.effect_git_dir

                    def close(self) -> None:
                        inner.close()
                        raise physical_checkout.PhysicalCheckoutIdentityError(
                            "injected bound checkout close failure"
                        )

                return CloseFailingBound()

            def drifting_remote(stage: str, _effect_started: bool) -> str:
                return base if stage == "locked" else target

            leases = LeaseHarness()
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "bind_physical_checkout",
                    side_effect=bind_with_failing_close,
                ),
            ):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=drifting_remote,
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("remote_head_drift_after_lease", result["state"])
            self.assertTrue(result["bound_checkout_release_failed"])
            self.assertFalse(result["physical_identity_verified"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(1, leases.release_calls)

    def test_git_effects_are_routed_through_fd_bound_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            calls: list[tuple[Path, list[str]]] = []

            def recording_runner(run_repo: Path, argv: list[str]) -> dict[str, object]:
                calls.append((run_repo, list(argv)))
                return git(run_repo, argv)

            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    runner=recording_runner,
                )

            self.assertEqual("passed", result["receipt_status"])
            effect_calls = [
                (run_repo, argv)
                for run_repo, argv in calls
                if any(token in argv for token in {"fetch", "read-tree", "update-ref"})
            ]
            self.assertGreaterEqual(len(effect_calls), 3)
            for run_repo, argv in effect_calls:
                self.assertTrue(
                    str(run_repo).startswith("/proc/"),
                    (run_repo, argv),
                )
                self.assertTrue(
                    any(arg.startswith("--git-dir=/proc/") for arg in argv),
                    argv,
                )
                self.assertTrue(
                    any(arg.startswith("--work-tree=/proc/") for arg in argv),
                    argv,
                )

    def test_renamed_checkout_cannot_reenter_with_disjoint_path_leases(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, remote, base, target = self.fixture(root)
            retired = root / "retired"
            leases = ExactConflictLeaseHarness()
            nested_result: dict[str, object] | None = None
            swapped = False

            def outer_runner(
                run_repo: Path,
                argv: list[str],
            ) -> dict[str, object]:
                nonlocal nested_result, swapped
                if (
                    not swapped
                    and str(run_repo).startswith("/proc/")
                    and "fetch" in argv
                ):
                    repo.rename(retired)
                    renamed_physical = (
                        physical_checkout.capture_physical_checkout_identity(retired)
                    )
                    nested_result = sync_apply.apply(
                        repo=retired,
                        target_branch="main",
                        expected_local_head=base,
                        expected_remote_head=target,
                        expected_physical_identity_sha256=renamed_physical[
                            "physical_identity_sha256"
                        ],
                        remote="origin",
                        remote_target=str(remote),
                        confirmation=sync_apply.CONFIRMATION,
                        runner=git,
                        remote_head_reader=self.remote_reader(remote),
                        pinned_target_factory=self.pinned(remote),
                    )
                    swapped = True
                return git(run_repo, argv)

            with patched_leases(leases):
                outer_result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    runner=outer_runner,
                )

            self.assertTrue(swapped)
            self.assertIsNotNone(nested_result)
            assert nested_result is not None
            self.assertEqual("blocked", nested_result["receipt_status"])
            self.assertEqual("lease_acquisition_blocked", nested_result["state"])
            self.assertEqual(
                "physical-checkout-root:"
                + str(os.stat(retired).st_dev)
                + ":"
                + str(os.stat(retired).st_ino),
                next(
                    key.removeprefix("component:")
                    for key in outer_result["resource_keys"]
                    if key.startswith("component:physical-checkout-root:")
                ),
            )
            self.assertEqual(target, git_stdout(retired, "rev-parse", "HEAD"))

    def test_physical_resource_keys_collide_on_moved_git_directory_inode(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_a, _remote, _base, _target = self.fixture(root)
            repo_b = root / "repo-b"
            repo_b.mkdir()
            before = physical_checkout.capture_physical_checkout_identity(repo_a)

            (repo_a / ".git").rename(repo_b / ".git")
            after = physical_checkout.capture_physical_checkout_identity(repo_b)

            before_keys = set(sync_apply._physical_checkout_resource_keys(before))
            after_keys = set(sync_apply._physical_checkout_resource_keys(after))
            self.assertNotEqual(before["root"]["inode"], after["root"]["inode"])
            self.assertEqual(before["git_dir"]["inode"], after["git_dir"]["inode"])
            self.assertEqual(before["common_dir"]["inode"], after["common_dir"]["inode"])
            self.assertEqual(
                1,
                len(
                    {
                        key
                        for key in before_keys & after_keys
                        if key.startswith("component:physical-git-common-dir:")
                    }
                ),
            )

    def test_same_path_replacement_during_effect_cannot_receive_git_effects(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, remote, base, target = self.fixture(root)
            retired = root / "retired"
            leases = LeaseHarness()
            swapped = False

            def swapping_runner(
                run_repo: Path,
                argv: list[str],
            ) -> dict[str, object]:
                nonlocal swapped
                if (
                    not swapped
                    and str(run_repo).startswith("/proc/")
                    and "fetch" in argv
                ):
                    repo.rename(retired)
                    subprocess.run(
                        [
                            "git",
                            "clone",
                            "-q",
                            "-b",
                            "main",
                            str(remote),
                            str(repo),
                        ],
                        check=True,
                    )
                    subprocess.run(
                        ["git", "-C", str(repo), "reset", "-q", "--hard", base],
                        check=True,
                    )
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/remotes/origin/main",
                            base,
                        ],
                        check=True,
                    )
                    swapped = True
                return git(run_repo, argv)

            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    runner=swapping_runner,
                )

            self.assertTrue(swapped)
            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual(
                "physical_checkout_identity_drift_final",
                result["state"],
            )
            self.assertTrue(result["readback_required"])
            self.assertEqual(target, result["readback"]["head"])
            self.assertEqual(target, git_stdout(retired, "rev-parse", "HEAD"))
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))

    def test_already_synced_rebinds_original_checkout_before_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, remote, base, target = self.fixture(root)
            retired = root / "retired"
            replacement = root / "replacement"
            swapped = False
            restored = False

            def swapping_runner(
                run_repo: Path,
                argv: list[str],
            ) -> dict[str, object]:
                nonlocal swapped
                if not swapped:
                    repo.rename(retired)
                    subprocess.run(
                        [
                            "git",
                            "clone",
                            "-q",
                            "-b",
                            "main",
                            str(remote),
                            str(repo),
                        ],
                        check=True,
                    )
                    swapped = True
                return git(run_repo, argv)

            ordinary_remote_reader = self.remote_reader(remote)

            def restoring_remote_reader(stage: str, effect_started: bool) -> str:
                nonlocal restored
                if stage == "before" and not restored:
                    repo.rename(replacement)
                    retired.rename(repo)
                    restored = True
                return ordinary_remote_reader(stage, effect_started)

            result = self.apply(
                repo,
                remote,
                base,
                target,
                runner=swapping_runner,
                remote_reader=restoring_remote_reader,
            )

            self.assertTrue(swapped)
            self.assertTrue(restored)
            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual(
                "replay_readback_drift_before_success",
                result["state"],
            )
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(target, git_stdout(replacement, "rev-parse", "HEAD"))

    def test_already_synced_rechecks_remote_immediately_before_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            first_leases = LeaseHarness()
            with patched_leases(first_leases):
                first = self.apply(repo, remote, base, target)
            self.assertEqual("synced", first["state"])

            stages: list[str] = []
            ordinary_remote_reader = self.remote_reader(remote)

            def drifting_remote_reader(stage: str, effect_started: bool) -> str:
                stages.append(stage)
                if stage == "replay-final":
                    return base
                return ordinary_remote_reader(stage, effect_started)

            replay_leases = LeaseHarness()
            with patched_leases(replay_leases):
                result = self.apply(
                    repo,
                    remote,
                    target,
                    target,
                    remote_reader=drifting_remote_reader,
                )

            self.assertEqual(["before", "replay-final"], stages)
            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("remote_head_mismatch", result["state"])
            self.assertEqual(base, result["actual_remote_head"])
            self.assertFalse(result["remote_head_verified"])
            self.assertFalse(result["physical_identity_verified"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(0, replay_leases.acquire_calls)

    def test_already_synced_final_remote_read_failure_blocks_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            first_leases = LeaseHarness()
            with patched_leases(first_leases):
                first = self.apply(repo, remote, base, target)
            self.assertEqual("synced", first["state"])

            ordinary_remote_reader = self.remote_reader(remote)

            def failing_remote_reader(stage: str, effect_started: bool) -> str:
                if stage == "replay-final":
                    raise RuntimeError("injected final replay remote read failure")
                return ordinary_remote_reader(stage, effect_started)

            replay_leases = LeaseHarness()
            with patched_leases(replay_leases):
                result = self.apply(
                    repo,
                    remote,
                    target,
                    target,
                    remote_reader=failing_remote_reader,
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("remote_read_failed", result["state"])
            self.assertFalse(result["remote_head_verified"])
            self.assertFalse(result["physical_identity_verified"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual("RuntimeError", result["error_class"])
            self.assertEqual(0, replay_leases.acquire_calls)

    def test_in_place_local_drift_during_replay_final_remote_read_blocks_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            first_leases = LeaseHarness()
            with patched_leases(first_leases):
                first = self.apply(repo, remote, base, target)
            self.assertEqual("synced", first["state"])

            changed = False
            ordinary_remote_reader = self.remote_reader(remote)

            def drifting_remote_reader(stage: str, effect_started: bool) -> str:
                nonlocal changed
                if stage == "replay-final" and not changed:
                    (repo / "state.txt").write_text(
                        "in-place replay drift\n",
                        encoding="utf-8",
                    )
                    changed = True
                return ordinary_remote_reader(stage, effect_started)

            replay_leases = LeaseHarness()
            with patched_leases(replay_leases):
                result = self.apply(
                    repo,
                    remote,
                    target,
                    target,
                    remote_reader=drifting_remote_reader,
                )

            self.assertTrue(changed)
            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual(
                "replay_readback_drift_before_success",
                result["state"],
            )
            self.assertTrue(result["remote_head_verified"])
            self.assertTrue(result["physical_identity_verified"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(0, replay_leases.acquire_calls)
            self.assertIn("state.txt", git_stdout(repo, "status", "--porcelain"))

    def test_replay_rechecks_local_after_terminal_physical_verification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            first_leases = LeaseHarness()
            with patched_leases(first_leases):
                first = self.apply(repo, remote, base, target)
            self.assertEqual("synced", first["state"])

            replay_final_seen = False
            changed = False
            ordinary_remote_reader = self.remote_reader(remote)
            real_capture = physical_checkout.capture_physical_checkout_identity

            def observing_remote_reader(stage: str, effect_started: bool) -> str:
                nonlocal replay_final_seen
                if stage == "replay-final":
                    replay_final_seen = True
                return ordinary_remote_reader(stage, effect_started)

            def capture_with_in_place_drift(path: Path):
                nonlocal changed
                identity = real_capture(path)
                if replay_final_seen and not changed:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/heads/main",
                            base,
                            target,
                        ],
                        check=True,
                    )
                    changed = True
                return identity

            replay_leases = LeaseHarness()
            with (
                patched_leases(replay_leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "capture_physical_checkout_identity",
                    side_effect=capture_with_in_place_drift,
                ),
            ):
                result = self.apply(
                    repo,
                    remote,
                    target,
                    target,
                    remote_reader=observing_remote_reader,
                )

            self.assertTrue(replay_final_seen)
            self.assertTrue(changed)
            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual(
                "replay_readback_drift_before_success",
                result["state"],
            )
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual(0, replay_leases.acquire_calls)

    def test_path_replacement_during_replay_final_remote_read_cannot_report_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, remote, base, target = self.fixture(root)
            first_leases = LeaseHarness()
            with patched_leases(first_leases):
                first = self.apply(repo, remote, base, target)
            self.assertEqual("synced", first["state"])

            retired = root / "retired-replay"
            swapped = False
            ordinary_remote_reader = self.remote_reader(remote)

            def swapping_remote_reader(stage: str, effect_started: bool) -> str:
                nonlocal swapped
                if stage == "replay-final" and not swapped:
                    repo.rename(retired)
                    subprocess.run(
                        [
                            "git",
                            "clone",
                            "-q",
                            "-b",
                            "main",
                            str(remote),
                            str(repo),
                        ],
                        check=True,
                    )
                    swapped = True
                return ordinary_remote_reader(stage, effect_started)

            replay_leases = LeaseHarness()
            with patched_leases(replay_leases):
                result = self.apply(
                    repo,
                    remote,
                    target,
                    target,
                    remote_reader=swapping_remote_reader,
                )

            self.assertTrue(swapped)
            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual(
                "physical_checkout_identity_drift_before_replay_success",
                result["state"],
            )
            self.assertFalse(result["physical_identity_verified"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(0, replay_leases.acquire_calls)
            self.assertEqual(target, git_stdout(retired, "rev-parse", "HEAD"))
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))

    def test_in_place_branch_drift_during_final_remote_read_cannot_report_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            changed = False
            ordinary_remote_reader = self.remote_reader(remote)

            def drifting_remote_reader(stage: str, effect_started: bool) -> str:
                nonlocal changed
                if stage == "final" and not changed:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/heads/main",
                            base,
                            target,
                        ],
                        check=True,
                    )
                    changed = True
                return ordinary_remote_reader(stage, effect_started)

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=drifting_remote_reader,
                )

            self.assertTrue(changed)
            self.assertNotEqual("passed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertFalse(result["post_state_verified"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)

    def test_synced_rechecks_local_after_terminal_physical_verification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            final_remote_seen = False
            changed = False
            ordinary_remote_reader = self.remote_reader(remote)
            real_capture = physical_checkout.capture_physical_checkout_identity

            def observing_remote_reader(stage: str, effect_started: bool) -> str:
                nonlocal final_remote_seen
                if stage == "final":
                    final_remote_seen = True
                return ordinary_remote_reader(stage, effect_started)

            def capture_with_in_place_drift(path: Path):
                nonlocal changed
                identity = real_capture(path)
                if final_remote_seen and not changed:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/heads/main",
                            base,
                            target,
                        ],
                        check=True,
                    )
                    changed = True
                return identity

            leases = LeaseHarness()
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "capture_physical_checkout_identity",
                    side_effect=capture_with_in_place_drift,
                ),
            ):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=observing_remote_reader,
                )

            self.assertTrue(final_remote_seen)
            self.assertTrue(changed)
            self.assertNotEqual("passed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)

    def test_path_replacement_during_final_remote_read_cannot_report_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, remote, base, target = self.fixture(root)
            retired = root / "retired"
            swapped = False
            ordinary_remote_reader = self.remote_reader(remote)

            def swapping_remote_reader(stage: str, effect_started: bool) -> str:
                nonlocal swapped
                if stage == "final" and not swapped:
                    repo.rename(retired)
                    subprocess.run(
                        [
                            "git",
                            "clone",
                            "-q",
                            "-b",
                            "main",
                            str(remote),
                            str(repo),
                        ],
                        check=True,
                    )
                    subprocess.run(
                        ["git", "-C", str(repo), "reset", "-q", "--hard", base],
                        check=True,
                    )
                    swapped = True
                return ordinary_remote_reader(stage, effect_started)

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=swapping_remote_reader,
                )

            self.assertTrue(swapped)
            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual(
                "physical_checkout_identity_drift_final",
                result["state"],
            )
            self.assertFalse(result["physical_identity_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(target, git_stdout(retired, "rev-parse", "HEAD"))
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))

    def test_successful_clean_fast_forward(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("passed", result["receipt_status"])
            self.assertEqual("synced", result["state"])
            self.assertTrue(result["serialization_verified"])
            self.assertFalse(result["remote_head_verified"])
            self.assertTrue(result["remote_head_bound_observed"])
            self.assertEqual("final", result["remote_head_observation_stage"])
            self.assertTrue(result["fast_forward_verified"])
            self.assertTrue(result["preimage_verified"])
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("main", git_stdout(repo, "branch", "--show-current"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))
            self.assertEqual("remote\n", (repo / "state.txt").read_text(encoding="utf-8"))
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(["convergence"], leases.work_admission_modes)
            self.assertEqual(1, leases.release_calls)
            self.assertEqual({}, leases.live)
            self.assertIsNotNone(leases.release_expected_leases)
            self.assertEqual(
                set(result["resource_keys"]),
                {
                    str(item["resource_key"])
                    for item in (leases.release_expected_leases or [])
                },
            )
            self.assertIn(f"repo:{repo}", result["resource_keys"])
            self.assertIn(f"path:{repo}", result["resource_keys"])
            self.assertIn(f"path:{repo / '.git'}", result["resource_keys"])
            self.assertFalse(
                any(":branch:" in key for key in result["resource_keys"])
            )

    def test_materializes_absent_remote_commit_before_ancestry_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture_remote_object_absent(Path(tmp))
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("passed", result["receipt_status"])
            self.assertEqual("synced", result["state"])
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))
            subprocess.run(
                ["git", "-C", str(repo), "cat-file", "-e", f"{target}^{{commit}}"],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)

    def test_dirty_checkout_is_blocked_before_leases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            (repo / "dirty.txt").write_text("dirty\n", encoding="utf-8")
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("dirty_checkout", result["state"])
            self.assertEqual(0, leases.acquire_calls)
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))

    def test_wrong_local_head_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            wrong = "1" * len(base)
            with patched_leases(leases):
                result = self.apply(repo, remote, wrong, target)

            self.assertEqual("local_head_mismatch", result["state"])
            self.assertEqual(0, leases.acquire_calls)

    def test_wrong_remote_head_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, base, base)

            self.assertEqual("remote_head_mismatch", result["state"])
            self.assertEqual(target, result["actual_remote_head"])
            self.assertEqual(0, leases.acquire_calls)

    def test_non_fast_forward_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            (repo / "local.txt").write_text("local\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "local.txt"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "local diverges"],
                check=True,
            )
            local = git_stdout(repo, "rev-parse", "HEAD")
            self.assertNotEqual(base, local)
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, local, target)

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("non_fast_forward", result["state"])
            self.assertTrue(result["effect_started"])
            self.assertFalse(result["worktree_effect_started"])
            self.assertFalse(result["branch_cas_started"])
            self.assertTrue(result["serialization_verified"])
            self.assertTrue(result["remote_head_verified"])
            self.assertFalse(result["fast_forward_verified"])
            self.assertTrue(result["preimage_verified"])
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)
            self.assertEqual(local, git_stdout(repo, "rev-parse", "HEAD"))

    def test_wrong_current_branch_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            subprocess.run(
                ["git", "-C", str(repo), "switch", "-q", "publisher"], check=True
            )
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("canonical_checkout_mismatch", result["state"])
            self.assertEqual("publisher", git_stdout(repo, "branch", "--show-current"))
            self.assertEqual(0, leases.acquire_calls)

    def test_success_keeps_target_branch_attached(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("synced", result["state"])
            self.assertEqual("main", git_stdout(repo, "branch", "--show-current"))
            self.assertEqual(target, git_stdout(repo, "rev-parse", "refs/heads/main"))

    def test_success_creates_no_merge_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            target_parents_before = git_stdout(repo, "rev-list", "--parents", "-n", "1", target)
            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)
            target_parents_after = git_stdout(repo, "rev-list", "--parents", "-n", "1", "HEAD")

            self.assertFalse(result["merge_commit_created"])
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(target_parents_before, target_parents_after)

    def test_replay_is_idempotent_without_new_leases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            with patched_leases(leases):
                first = self.apply(repo, remote, base, target)
            self.assertEqual("synced", first["state"])

            second_leases = LeaseHarness()
            with patched_leases(second_leases):
                second = self.apply(repo, remote, base, target)

            self.assertEqual("passed", second["receipt_status"])
            self.assertEqual("already_synced", second["state"])
            self.assertFalse(second["remote_head_verified"])
            self.assertTrue(second["remote_head_bound_observed"])
            self.assertEqual(
                "replay-final",
                second["remote_head_observation_stage"],
            )
            self.assertTrue(second["idempotent"])
            self.assertEqual(0, second_leases.acquire_calls)

    def test_branch_cas_failure_after_worktree_update_is_outcome_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            def failing_runner(path: Path, argv: list[str]) -> dict[str, object]:
                if argv[-4:] == ["update-ref", "refs/heads/main", target, base]:
                    return {
                        "returncode": 1,
                        "stdout": "",
                        "stderr": "injected CAS failure",
                    }
                return git(path, argv)

            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    runner=failing_runner,
                )

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["readback_required"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual("M  state.txt", git_stdout(repo, "status", "--porcelain"))
            self.assertEqual(
                git_stdout(repo, "rev-parse", f"{target}^{{tree}}"),
                git_stdout(repo, "write-tree"),
            )
            self.assertNotEqual(
                git_stdout(repo, "rev-parse", f"{base}^{{tree}}"),
                git_stdout(repo, "write-tree"),
            )
            self.assertEqual(
                "state.txt",
                git_stdout(repo, "diff", "--cached", "--name-only"),
            )
            self.assertEqual(1, leases.release_calls)

    def test_cas_failure_with_release_failure_preserves_git_ambiguity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            def failing_runner(path: Path, argv: list[str]) -> dict[str, object]:
                if argv[-4:] == ["update-ref", "refs/heads/main", target, base]:
                    return {
                        "returncode": 1,
                        "stdout": "",
                        "stderr": "injected CAS failure",
                    }
                return git(path, argv)

            def failing_release(
                owner_id: str,
                resource_keys: list[str],
                *,
                expected_leases: list[dict[str, object]] | None = None,
                force: bool = False,
            ) -> dict[str, object]:
                del owner_id, resource_keys, expected_leases, force
                raise RuntimeError("cleanup state unknown")

            with (
                patch.object(sync_apply.resources, "acquire_resources", leases.acquire),
                patch.object(sync_apply.resources, "inspect_resources", leases.inspect),
                patch.object(sync_apply.resources, "release_resources", failing_release),
            ):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    runner=failing_runner,
                )

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["lease_cleanup_required"])
            self.assertEqual("failed", result["lease_release"]["status"])
            self.assertIn(
                "authoritative local and remote readback",
                result["next_action"],
            )
            self.assertIn("inspect and clean", result["next_action"])
            self.assertEqual(
                "authoritative local and remote readback before any new intent",
                result["effect_next_action"],
            )
            self.assertIn(
                "inspect and clean",
                result["lease_cleanup_next_action"],
            )
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual("M  state.txt", git_stdout(repo, "status", "--porcelain"))
            self.assertEqual(
                git_stdout(repo, "rev-parse", f"{target}^{{tree}}"),
                git_stdout(repo, "write-tree"),
            )

    def test_invalid_lease_snapshot_release_failure_surfaces_cleanup_required(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            def malformed_acquire(
                owner_id: str,
                resource_keys: list[str],
                *,
                purpose: str,
                ttl_seconds: int,
                metadata: dict[str, object] | None = None,
                _work_admission_mode: str = "normal",
            ) -> dict[str, object]:
                acquired = leases.acquire(
                    owner_id,
                    resource_keys,
                    purpose=purpose,
                    ttl_seconds=ttl_seconds,
                    metadata=metadata,
                    _work_admission_mode=_work_admission_mode,
                )
                snapshots = list(acquired["leases"])
                return {"leases": snapshots[:-1]}

            def failing_release(
                owner_id: str,
                resource_keys: list[str],
                *,
                expected_leases: list[dict[str, object]] | None = None,
                force: bool = False,
            ) -> dict[str, object]:
                del owner_id, resource_keys, expected_leases, force
                leases.release_calls += 1
                raise RuntimeError("cleanup state unknown")

            with (
                patch.object(
                    sync_apply.resources,
                    "acquire_resources",
                    malformed_acquire,
                ),
                patch.object(
                    sync_apply.resources,
                    "release_resources",
                    failing_release,
                ),
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("lease_snapshot_invalid", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["readback_required"])
            self.assertTrue(result["lease_cleanup_required"])
            self.assertEqual("failed", result["lease_release"]["status"])
            self.assertEqual("RuntimeError", result["lease_release"]["error_class"])
            self.assertIn(
                "authoritative local and remote readback",
                result["next_action"],
            )
            self.assertIn("inspect and clean", result["next_action"])
            self.assertIn(
                "inspect and clean",
                result["lease_cleanup_next_action"],
            )
            self.assertEqual(1, leases.release_calls)
            self.assertEqual(5, len(leases.live))
            self.assertEqual(
                1,
                sum(
                    key.startswith("component:physical-checkout-root:")
                    for key in leases.live
                ),
            )
            self.assertEqual(
                1,
                sum(
                    key.startswith("component:physical-git-common-dir:")
                    for key in leases.live
                ),
            )
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))

    def test_post_lease_inspect_exception_with_release_failure_is_fail_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            def failing_inspect(
                _keys: list[str],
            ) -> dict[str, dict[str, object]]:
                raise RuntimeError("lease inspection unavailable")

            def failing_release(
                owner_id: str,
                resource_keys: list[str],
                *,
                expected_leases: list[dict[str, object]] | None = None,
                force: bool = False,
            ) -> dict[str, object]:
                del owner_id, resource_keys, expected_leases, force
                leases.release_calls += 1
                raise RuntimeError("cleanup state unknown")

            with (
                patch.object(sync_apply.resources, "acquire_resources", leases.acquire),
                patch.object(sync_apply.resources, "inspect_resources", failing_inspect),
                patch.object(sync_apply.resources, "release_resources", failing_release),
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["serialization_verified"])
            self.assertFalse(result["remote_head_verified"])
            self.assertFalse(result["fast_forward_verified"])
            self.assertFalse(result["preimage_verified"])
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["readback_required"])
            self.assertTrue(result["lease_cleanup_required"])
            self.assertEqual("failed", result["lease_release"]["status"])
            self.assertEqual("RuntimeError", result["error_class"])
            self.assertEqual(1, leases.release_calls)
            self.assertIn(
                "authoritative local and remote readback",
                result["next_action"],
            )
            self.assertIn("inspect and clean", result["next_action"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))

    def test_post_lease_snapshot_exception_with_release_failure_is_fail_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            real_snapshot = sync_apply._snapshot
            snapshot_calls = 0

            def failing_locked_snapshot(*args: object, **kwargs: object) -> dict[str, object]:
                nonlocal snapshot_calls
                snapshot_calls += 1
                if snapshot_calls >= 2:
                    raise sync_apply.PostMergeSyncApplyError(
                        "locked checkout readback unavailable"
                    )
                return real_snapshot(*args, **kwargs)

            def failing_release(
                owner_id: str,
                resource_keys: list[str],
                *,
                expected_leases: list[dict[str, object]] | None = None,
                force: bool = False,
            ) -> dict[str, object]:
                del owner_id, resource_keys, expected_leases, force
                leases.release_calls += 1
                raise RuntimeError("cleanup state unknown")

            with (
                patch.object(sync_apply.resources, "acquire_resources", leases.acquire),
                patch.object(sync_apply.resources, "inspect_resources", leases.inspect),
                patch.object(sync_apply.resources, "release_resources", failing_release),
                patch.object(sync_apply, "_snapshot", failing_locked_snapshot),
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertTrue(result["serialization_verified"])
            self.assertFalse(result["remote_head_verified"])
            self.assertFalse(result["fast_forward_verified"])
            self.assertFalse(result["preimage_verified"])
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["readback_required"])
            self.assertTrue(result["lease_cleanup_required"])
            self.assertEqual(
                "PostMergeSyncApplyError",
                result["readback"]["readback_error_type"],
            )
            self.assertEqual(1, leases.release_calls)
            self.assertIn(
                "authoritative local and remote readback",
                result["next_action"],
            )
            self.assertIn("inspect and clean", result["next_action"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))

    def test_preimage_drift_after_lease_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))

            def drift() -> None:
                (repo / "drift.txt").write_text("external drift\n", encoding="utf-8")

            leases = LeaseHarness(acquire_effect=drift)
            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("preimage_drift_after_lease", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["remote_head_verified"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(1, leases.release_calls)
            self.assertEqual({}, leases.live)
            self.assertIsNotNone(leases.release_expected_leases)

    def test_remote_drift_after_lease_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            calls = 0

            def drifting_remote(_stage: str, _effect_started: bool) -> str:
                nonlocal calls
                calls += 1
                return target if calls == 1 else base

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=drifting_remote,
                )

            self.assertEqual("remote_head_drift_after_lease", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["remote_head_verified"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(1, leases.release_calls)

    def test_remote_drift_after_fetch_invalidates_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))

            def drifting_remote(stage: str, _effect_started: bool) -> str:
                return base if stage == "after_fetch" else target

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=drifting_remote,
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("effect_failed_before_branch_cas", result["state"])
            self.assertTrue(result["effect_started"])
            self.assertFalse(result["branch_cas_started"])
            self.assertFalse(result["remote_head_verified"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))
            self.assertEqual(1, leases.release_calls)

    def test_tracking_ref_advance_before_branch_check_requires_readback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            def branch_ref_missing_after_tracking_update(
                path: Path,
                argv: list[str],
            ) -> dict[str, object]:
                if argv[-4:] == [
                    "show-ref",
                    "--verify",
                    "--hash",
                    "refs/heads/main",
                ]:
                    return {
                        "returncode": 1,
                        "stdout": "",
                        "stderr": "",
                    }
                return git(path, argv)

            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    runner=branch_ref_missing_after_tracking_update,
                )

            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertTrue(result["effect_started"])
            self.assertFalse(result["worktree_effect_started"])
            self.assertFalse(result["branch_cas_started"])
            self.assertTrue(result["remote_head_verified"])
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["post_state_verified"])
            self.assertEqual(
                target,
                git_stdout(repo, "rev-parse", "refs/remotes/origin/main"),
            )
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))
            self.assertEqual(target, result["readback"]["tracking_head"])
            self.assertEqual(1, leases.release_calls)

    def test_error_readback_success_records_bound_remote_observation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            stages: list[str] = []
            ordinary_remote_reader = self.remote_reader(remote)

            def recovering_remote(stage: str, effect_started: bool) -> str:
                stages.append(stage)
                if stage == "final":
                    raise RuntimeError("injected final remote read failure")
                return ordinary_remote_reader(stage, effect_started)

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=recovering_remote,
                )

            self.assertEqual("passed", result["receipt_status"])
            self.assertEqual("effect_confirmed_after_error", result["state"])
            self.assertFalse(result["remote_head_verified"])
            self.assertTrue(result["remote_head_bound_observed"])
            self.assertEqual(
                "error_readback",
                result["remote_head_observation_stage"],
            )
            self.assertTrue(result["post_state_verified"])
            self.assertIn("error_readback", stages)
            self.assertFalse(result["retry_authorized"])

    def test_error_readback_rechecks_local_state_after_remote_read(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            changed = False

            def recovering_remote(stage: str, _effect_started: bool) -> str:
                nonlocal changed
                if stage == "final":
                    raise RuntimeError("injected final remote read failure")
                if stage == "error_readback" and not changed:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/heads/main",
                            base,
                            target,
                        ],
                        check=True,
                    )
                    changed = True
                    return target
                return target

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=recovering_remote,
                )

            self.assertTrue(changed)
            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(target, result["remote_readback"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)

    def test_error_readback_rechecks_local_after_physical_verification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            error_readback_seen = False
            changed = False
            real_capture = physical_checkout.capture_physical_checkout_identity

            def recovering_remote(stage: str, _effect_started: bool) -> str:
                nonlocal error_readback_seen
                if stage == "final":
                    raise RuntimeError("injected final remote read failure")
                if stage == "error_readback":
                    error_readback_seen = True
                return target

            def capture_with_in_place_drift(path: Path):
                nonlocal changed
                identity = real_capture(path)
                if error_readback_seen and not changed:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/heads/main",
                            base,
                            target,
                        ],
                        check=True,
                    )
                    changed = True
                return identity

            leases = LeaseHarness()
            with (
                patched_leases(leases),
                patch.object(
                    sync_apply.physical_checkout,
                    "capture_physical_checkout_identity",
                    side_effect=capture_with_in_place_drift,
                ),
            ):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=recovering_remote,
                )

            self.assertTrue(error_readback_seen)
            self.assertTrue(changed)
            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["local_post_state_verified"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(target, result["remote_readback"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))
            self.assertEqual(1, leases.acquire_calls)
            self.assertEqual(1, leases.release_calls)

    def test_error_readback_remote_drift_rechecks_local_state(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            changed = False

            def drifting_remote(stage: str, _effect_started: bool) -> str:
                nonlocal changed
                if stage == "final":
                    return base
                if stage == "error_readback" and not changed:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/heads/main",
                            base,
                            target,
                        ],
                        check=True,
                    )
                    changed = True
                    return base
                return target

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=drifting_remote,
                )

            self.assertTrue(changed)
            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["local_post_state_verified"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(base, result["remote_readback"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))

    def test_error_readback_unreadable_rechecks_local_state(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            changed = False

            def unreadable_remote(stage: str, _effect_started: bool) -> str:
                nonlocal changed
                if stage == "final":
                    raise RuntimeError("injected final remote read failure")
                if stage == "error_readback" and not changed:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "update-ref",
                            "refs/heads/main",
                            base,
                            target,
                        ],
                        check=True,
                    )
                    changed = True
                    raise RuntimeError("injected recovery remote read failure")
                return target

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=unreadable_remote,
                )

            self.assertTrue(changed)
            self.assertEqual("failed", result["receipt_status"])
            self.assertEqual("outcome_unknown", result["state"])
            self.assertFalse(result["local_post_state_verified"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual("RuntimeError", result["remote_readback_error_type"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "refs/heads/main"))

    def test_final_remote_drift_blocks_even_when_local_effect_is_exact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))

            def drifting_remote(stage: str, _effect_started: bool) -> str:
                if stage in {"final", "error_readback"}:
                    return base
                return target

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=drifting_remote,
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("effect_confirmed_remote_drift", result["state"])
            self.assertTrue(result["local_post_state_verified"])
            self.assertFalse(result["post_state_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertFalse(result["remote_head_verified"])
            self.assertEqual(base, result["remote_readback"])
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))
            self.assertEqual(1, leases.release_calls)

    def test_final_remote_unreadable_invalidates_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))

            def unreadable_remote(stage: str, _effect_started: bool) -> str:
                if stage in {"final", "error_readback"}:
                    raise RuntimeError("remote head unavailable")
                return target

            leases = LeaseHarness()
            with patched_leases(leases):
                result = self.apply(
                    repo,
                    remote,
                    base,
                    target,
                    remote_reader=unreadable_remote,
                )

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("effect_confirmed_remote_unreadable", result["state"])
            self.assertTrue(result["local_post_state_verified"])
            self.assertFalse(result["post_state_verified"])
            self.assertFalse(result["remote_head_verified"])
            self.assertTrue(result["readback_required"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual("RuntimeError", result["remote_readback_error_type"])
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))
            self.assertEqual(1, leases.release_calls)

    def test_lease_drift_is_blocked_before_git_effect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            def missing_inspect(_keys: list[str]) -> dict[str, dict[str, object]]:
                return {}

            with (
                patch.object(sync_apply.resources, "acquire_resources", leases.acquire),
                patch.object(sync_apply.resources, "inspect_resources", missing_inspect),
                patch.object(sync_apply.resources, "release_resources", leases.release),
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("lease_preimage_drift", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual(1, leases.release_calls)


    def test_identical_concurrent_apply_blocks_second_before_git_effect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = ConcurrentLeaseHarness()
            leases.on_first_acquire = lambda: self.apply(
                repo,
                remote,
                base,
                target,
            )

            with (
                patch.object(
                    sync_apply.secrets,
                    "token_hex",
                    side_effect=["a" * 24, "b" * 24],
                ),
                patched_leases(leases),
            ):
                first = self.apply(repo, remote, base, target)

            self.assertEqual("synced", first["state"])
            self.assertIsNotNone(leases.nested_result)
            second = leases.nested_result or {}
            self.assertEqual("lease_acquisition_blocked", second["state"])
            self.assertFalse(second["effect_started"])
            self.assertFalse(second["retry_authorized"])
            self.assertEqual(2, leases.acquire_calls)
            self.assertEqual(2, len(leases.owner_ids))
            self.assertNotEqual(leases.owner_ids[0], leases.owner_ids[1])
            self.assertEqual(first["lease_owner_id"], leases.owner_ids[0])
            self.assertEqual(second["lease_owner_id"], leases.owner_ids[1])
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))


    def test_sync_lease_binds_exact_canonical_checkout_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            with patched_leases(leases):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("synced", result["state"])
            self.assertEqual(["convergence"], leases.work_admission_modes)
            self.assertEqual(1, len(leases.metadatas))
            metadata = leases.metadatas[0]
            self.assertIsInstance(metadata, dict)
            scope = metadata["scope_manifest"]
            self.assertEqual(str(repo), scope["repository"])
            self.assertEqual(str(repo), scope["worktree"])
            self.assertEqual("main", scope["branch"])
            self.assertEqual(base, scope["base_head"])
            self.assertEqual(target, scope["head"])
            self.assertEqual(["worktree-admin"], scope["effects"])
            self.assertEqual([str(repo)], scope["paths"])
            self.assertEqual(
                ["repository-worktree-admin"],
                scope["shared_gates"],
            )
            self.assertIn(f"repo:{repo}", result["resource_keys"])
            self.assertIn(f"path:{repo}", result["resource_keys"])
            self.assertIn(f"path:{repo / '.git'}", result["resource_keys"])

    def test_bureau_worktree_admin_keeps_convergence_admission(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            rejected = {
                "decision": "blocked",
                "read_only": True,
                "blockers": [{"code": "inventory-unavailable"}],
            }
            with (
                patch.object(sync_apply.bureau_leases, "BUREAU_REPOSITORY_ROOT", repo),
                patch.object(
                    sync_apply.bureau_leases,
                    "BUREAU_WORKTREE_ADMIN_KEY",
                    f"path:{repo / '.bureau-scopes' / 'worktree-admin'}",
                ),
                patched_leases(leases),
                patch.object(
                    sync_apply.resources.work_admission,
                    "require_repository_admission",
                    side_effect=(
                        sync_apply.resources.work_admission.WorkAdmissionBlocked(rejected)
                    ),
                ) as admission,
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("lease_acquisition_blocked", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertEqual(0, leases.acquire_calls)
            admission.assert_called_once()
            kwargs = admission.call_args.kwargs
            self.assertEqual("convergence", kwargs["mode"])
            self.assertEqual("broad_repository_lease", kwargs["operation"])
            self.assertEqual(str(repo), kwargs["repo"])
            self.assertEqual("main", kwargs["requested_scope"]["branch"])
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))

    def test_bureau_worktree_admin_rejects_non_read_only_admission(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            with (
                patch.object(sync_apply.bureau_leases, "BUREAU_REPOSITORY_ROOT", repo),
                patch.object(
                    sync_apply.bureau_leases,
                    "BUREAU_WORKTREE_ADMIN_KEY",
                    f"path:{repo / '.bureau-scopes' / 'worktree-admin'}",
                ),
                patched_leases(leases),
                patch.object(
                    sync_apply.resources.work_admission,
                    "require_repository_admission",
                    return_value={"decision": "allow", "read_only": False},
                ) as admission,
            ):
                result = self.apply(repo, remote, base, target)
            self.assertEqual("lease_acquisition_blocked", result["state"])
            self.assertEqual("RuntimeError", result["error_class"])
            self.assertFalse(result["effect_started"])
            self.assertEqual(0, leases.acquire_calls)
            admission.assert_called_once()
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))

    def test_bureau_worktree_admin_accepts_terminal_convergence_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            admission_states = (
                sync_apply.resources.work_admission.FOREIGN_LIFECYCLE_OWNER_CONVERGENCE_STATES
            )
            allowed_state = next(iter(admission_states))
            assessment = {
                "decision": "converge_first",
                "read_only": True,
                "blockers": [
                    {"code": "foreign-lifecycle-owner", "state": allowed_state}
                ],
            }
            with (
                patch.object(sync_apply.bureau_leases, "BUREAU_REPOSITORY_ROOT", repo),
                patch.object(
                    sync_apply.bureau_leases,
                    "BUREAU_WORKTREE_ADMIN_KEY",
                    f"path:{repo / '.bureau-scopes' / 'worktree-admin'}",
                ),
                patched_leases(leases),
                patch.object(
                    sync_apply.resources.work_admission,
                    "require_repository_admission",
                    return_value=assessment,
                ) as admission,
            ):
                result = self.apply(repo, remote, base, target)
            self.assertEqual("synced", result["state"])
            self.assertEqual(0, len(leases.live))
            admission.assert_called_once()
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))

    def test_bureau_main_uses_contract_bounded_worktree_admin_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()
            ttl_observed: list[int] = []
            self.assertEqual(sync_apply.LEASE_TTL_SECONDS, sync_apply._lease_ttl_seconds(repo))

            def bounded_acquire(
                owner_id: str,
                resource_keys: list[str],
                *,
                purpose: str,
                ttl_seconds: int,
                metadata: dict[str, object] | None = None,
                _work_admission_mode: str = "normal",
            ) -> dict[str, object]:
                ttl_observed.append(ttl_seconds)
                return leases.acquire(
                    owner_id,
                    resource_keys,
                    purpose=purpose,
                    ttl_seconds=ttl_seconds,
                    metadata=metadata,
                    _work_admission_mode=_work_admission_mode,
                )

            with (
                patch.object(sync_apply.bureau_leases, "BUREAU_REPOSITORY_ROOT", repo),
                patch.object(
                    sync_apply.bureau_leases,
                    "BUREAU_WORKTREE_ADMIN_KEY",
                    f"path:{repo / '.bureau-scopes' / 'worktree-admin'}",
                ),
                patched_leases(leases),
                patch.object(sync_apply.resources, "acquire_resources", bounded_acquire),
                patch.object(
                    sync_apply.resources.work_admission,
                    "require_repository_admission",
                    return_value={"decision": "allow", "read_only": True},
                ) as admission,
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("synced", result["state"])
            admission.assert_called_once()
            self.assertEqual("convergence", admission.call_args.kwargs["mode"])
            self.assertEqual(str(repo), admission.call_args.kwargs["repo"])
            self.assertEqual(
                [sync_apply.bureau_leases.MAX_EFFECT_GATE_TTL_SECONDS], ttl_observed
            )
            self.assertNotIn(f"repo:{repo}", result["resource_keys"])
            self.assertIn(
                f"path:{repo / '.bureau-scopes' / 'worktree-admin'}",
                result["resource_keys"],
            )
            self.assertEqual(0, len(leases.live))

    def test_foreign_repository_guard_conflict_blocks_before_git_effect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            attempted_keys: list[str] = []

            def blocked_acquire(
                owner_id: str,
                resource_keys: list[str],
                *,
                purpose: str,
                ttl_seconds: int,
                metadata: dict[str, object] | None = None,
                _work_admission_mode: str = "normal",
            ) -> dict[str, object]:
                self.assertEqual("convergence", _work_admission_mode)
                del owner_id, purpose, ttl_seconds
                attempted_keys.extend(resource_keys)
                raise RuntimeError("foreign broad repository lease")

            with patch.object(
                sync_apply.resources,
                "acquire_resources",
                blocked_acquire,
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("lease_acquisition_blocked", result["state"])
            self.assertFalse(result["effect_started"])
            self.assertFalse(result["retry_authorized"])
            self.assertIn(f"repo:{repo}", attempted_keys)
            self.assertIn(f"path:{repo}", attempted_keys)
            self.assertIn(f"path:{repo / '.git'}", attempted_keys)
            self.assertEqual(base, git_stdout(repo, "rev-parse", "HEAD"))
            self.assertEqual("", git_stdout(repo, "status", "--porcelain"))

    def test_lease_cleanup_uncertainty_never_authorizes_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote, base, target = self.fixture(Path(tmp))
            leases = LeaseHarness()

            def failing_release(
                owner_id: str,
                resource_keys: list[str],
                *,
                expected_leases: list[dict[str, object]] | None = None,
                force: bool = False,
            ) -> dict[str, object]:
                del owner_id, resource_keys, expected_leases, force
                raise RuntimeError("cleanup state unknown")

            with (
                patch.object(sync_apply.resources, "acquire_resources", leases.acquire),
                patch.object(sync_apply.resources, "inspect_resources", leases.inspect),
                patch.object(sync_apply.resources, "release_resources", failing_release),
            ):
                result = self.apply(repo, remote, base, target)

            self.assertEqual("blocked", result["receipt_status"])
            self.assertEqual("synced", result["state"])
            self.assertTrue(result["lease_cleanup_required"])
            self.assertRegex(
                str(result["lease_owner_id"]),
                r"^operator:post-merge-sync-[0-9a-f]{16}-[0-9a-f]{24}$",
            )
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(result["effect_started"])
            self.assertTrue(result["post_state_verified"])
            self.assertEqual("failed", result["lease_release"]["status"])
            self.assertIn("inspect and clean", result["next_action"])
            self.assertIn(
                "inspect and clean",
                result["lease_cleanup_next_action"],
            )
            self.assertEqual(target, git_stdout(repo, "rev-parse", "HEAD"))


class OperatorEntryLifecycleTests(unittest.TestCase):
    def fixture(self, home: Path):
        repo = home / "repos/heim-pc"
        repo.mkdir(parents=True)
        for args in (
            ["init", "-q", "-b", "main"],
            ["config", "user.name", "Operator test"],
            ["config", "user.email", "operator@example.invalid"],
            ["remote", "add", "origin", "https://github.com/heimgewebe/heim-pc.git"],
        ):
            self.assertEqual(0, git(repo, args)["returncode"])
        (repo / "scripts").mkdir()
        for filename in ("install_operator_entry.py", "check_operator_entry.py"):
            (repo / "scripts" / filename).write_text("# exact test script\n")
        self.assertEqual(0, git(repo, ["add", "scripts"])["returncode"])
        self.assertEqual(0, git(repo, ["commit", "-qm", "source"])["returncode"])
        head = git_stdout(repo, "rev-parse", "HEAD")
        for args in (
            ["update-ref", "refs/remotes/origin/main", head],
            ["branch", "--set-upstream-to=origin/main", "main"],
        ):
            self.assertEqual(0, git(repo, args)["returncode"])
        digest = physical_checkout.capture_physical_checkout_identity(repo)["physical_identity_sha256"]
        return repo, head, digest

    def test_projection_is_separately_leased_and_bound_to_exact_source(self):
        for case in ("applied", "unchanged", "stale", "partial", "lease-conflict"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                home = Path(directory).resolve()
                repo, head, digest = self.fixture(home)
                leases = LeaseHarness()
                receipt = {
                    "kind": "heim_pc_operator_entry_install_receipt",
                    "valid": True, "apply": True, "home": str(home),
                    "receiptPath": str(home / sync_apply._OPERATOR_ENTRY_STATE /
                                       "operator-entry-install-receipt.v1.json"),
                    "convergence": {"status": "unchanged" if case == "unchanged" else "applied",
                                    "sourceCommit": head},
                    "files": [{"target": str(home / relative)}
                              for relative in sync_apply._OPERATOR_ENTRY_TARGETS],
                    "sourceContractSha256": "a" * 64,
                }
                check = {
                    "kind": "heim_pc_operator_entry_check_receipt", "valid": True,
                    "requireInstalled": True, "contractSha256": "a" * 64, "errors": [],
                }
                observations = []
                def command(source, script, args):
                    self.assertEqual(repo, source)
                    self.assertTrue(all(
                        "path:" + str(home / relative) in leases.live
                        for relative in sync_apply._OPERATOR_ENTRY_TARGETS
                    ))
                    observations.append((script.name, args))
                    if case == "partial":
                        raise subprocess.CalledProcessError(2, args)
                    return receipt if script.name.startswith("install") else check

                if case == "lease-conflict":
                    leases.acquire_effect = lambda: (_ for _ in ()).throw(RuntimeError("foreign lease"))
                with (
                    patch.object(Path, "home", return_value=home),
                    patch("grabowski_operator._require_operator_mutation"),
                    patch.object(sync_apply.resources, "acquire_resources", side_effect=leases.acquire),
                    patch.object(sync_apply.resources, "inspect_resources", side_effect=leases.inspect),
                    patch.object(sync_apply.resources, "release_resources", side_effect=leases.release),
                    patch.object(sync_apply, "_operator_entry_command", side_effect=command),
                ):
                    result = sync_apply.converge_operator_entry(
                        repo=repo, expected_remote_head=head,
                        expected_physical_identity_sha256=digest,
                        remote_target="https://github.com/heimgewebe/heim-pc.git",
                        runner=git, remote_head_reader=lambda *_: "0" * 40 if case == "stale" else head,
                    )
                self.assertEqual({}, leases.live)
                self.assertFalse(result["retry_authorized"])
                if case in {"applied", "unchanged"}:
                    self.assertEqual("passed", result["status"], result)
                    self.assertEqual(case, result["state"])
                    self.assertEqual(
                        [("install_operator_entry.py", ["--home", str(home), "--apply", "--converge"]),
                         ("check_operator_entry.py", ["--home", str(home), "--require-installed"])],
                        observations,
                    )
                    self.assertTrue(result["post_state_verified"])
                elif case == "partial":
                    self.assertEqual("outcome_unknown", result["state"])
                    self.assertTrue(result["readback_required"])
                else:
                    self.assertEqual("blocked", result["status"], result)
                    self.assertFalse(result["effect_started"])
                    self.assertEqual([], observations)

    def test_projection_real_store_preserves_conflicts_in_both_directions(self):
        # Only the broad-write admission decision is stubbed for this disposable
        # fixture. All actual SQLite resource conflict/acquisition/release rules
        # run unmodified, including the branch-only mutation resource.
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            repo, head, digest = self.fixture(home)
            store = sync_apply.resources
            main_key = f"repo:{repo}:branch:main"
            broad_key = f"repo:{repo}"
            source_key = f"path:{repo / 'scripts/install_operator_entry.py'}"
            target_key = f"path:{home / 'AGENTS.md'}"
            foreign = [f"repo:{repo}:branch:fix/ipad",
                       f"path:{repo / 'nixos/system/modules/ipad.nix'}"]
            writer = "operator:entry-test-writer"
            ipad = "operator:entry-test-ipad"
            receipt = {
                "kind": "heim_pc_operator_entry_install_receipt",
                "valid": True, "apply": True, "home": str(home),
                "receiptPath": str(home / sync_apply._OPERATOR_ENTRY_STATE /
                                   "operator-entry-install-receipt.v1.json"),
                "convergence": {"status": "applied", "sourceCommit": head},
                "files": [{"target": str(home / relative)}
                          for relative in sync_apply._OPERATOR_ENTRY_TARGETS],
                "sourceContractSha256": "a" * 64,
            }
            check = {
                "kind": "heim_pc_operator_entry_check_receipt", "valid": True,
                "requireInstalled": True, "contractSha256": "a" * 64, "errors": [],
            }
            observed = []

            def acquire(owner, keys):
                return store.acquire_resources(
                    owner, keys, purpose="isolated operator-entry regression",
                    admission_assessor=lambda **_: {
                        "decision": "allow", "blockers": [], "read_only": True,
                    },
                )

            def command(source, script, args):
                observed.append(script.name)
                required = [main_key, f"path:{repo}", f"path:{repo / '.git'}",
                            *sync_apply._physical_checkout_resource_keys(
                                physical_checkout.capture_physical_checkout_identity(repo)),
                            *(f"path:{repo / relative}"
                              for relative in sync_apply._OPERATOR_ENTRY_INPUTS),
                            *(f"path:{home / relative}"
                              for relative in sync_apply._OPERATOR_ENTRY_TARGETS)]
                live = store.inspect_resources(required)
                self.assertEqual(set(required), set(live))
                self.assertEqual(1, len({lease["owner_id"] for lease in live.values()}))
                self.assertTrue(all(lease["owner_id"] == ipad
                                    for lease in store.inspect_resources(foreign).values()))
                if script.name.startswith("install"):
                    for key in (broad_key, main_key, source_key, target_key):
                        with self.assertRaises(store.ResourceConflict, msg=key):
                            acquire(writer, [key])
                    return receipt
                return check

            def converge():
                return sync_apply.converge_operator_entry(
                    repo=repo, expected_remote_head=head,
                    expected_physical_identity_sha256=digest,
                    remote_target="https://github.com/heimgewebe/heim-pc.git",
                    runner=git, remote_head_reader=lambda *_: head,
                )

            with (
                patch.object(Path, "home", return_value=home),
                patch("grabowski_operator._require_operator_mutation"),
                patch.object(store, "RESOURCE_DB", home / "resource-test.sqlite3"),
                patch.object(sync_apply, "_operator_entry_command", side_effect=command),
            ):
                # A pre-existing broad reservation must block even though the
                # projection itself only holds exact resources.
                acquire(writer, [broad_key])
                result = converge()
                self.assertFalse(result["effect_started"], result)
                self.assertEqual("blocked", result["status"])
                self.assertEqual(writer, store.inspect_resources([broad_key])[broad_key]["owner_id"])
                store.release_resources(writer, [broad_key])

                # Failure acquiring the second group releases only our first
                # group, never the existing branch owner or its resources.
                acquire(ipad, foreign)
                acquire(writer, [main_key])
                result = converge()
                self.assertFalse(result["effect_started"], result)
                self.assertEqual("blocked", result["status"])
                self.assertEqual("released", result["lease_release"]["status"])
                self.assertEqual(writer, store.inspect_resources([main_key])[main_key]["owner_id"])
                self.assertEqual([], store.list_resources(owner_id=result["lease_owner_id"]))
                self.assertEqual([], observed)
                store.release_resources(writer, [main_key])

                # A disjoint Worktree branch/path writer stays live during
                # projection; exact writers in either acquisition order block.
                result = converge()
                self.assertEqual("passed", result["status"], result)
                self.assertTrue(result["post_state_verified"])
                self.assertEqual(["install_operator_entry.py", "check_operator_entry.py"], observed)
                self.assertEqual([], store.list_resources(owner_id=result["lease_owner_id"]))
                self.assertEqual(set(foreign), set(store.inspect_resources(foreign)))
                store.release_resources(ipad, foreign)
                self.assertEqual([], store.list_resources())

    def test_projection_uses_core_without_importing_packaged_entrypoint(self):
        # The installed module map names the assembled runtime grabowski_operator
        # and the actual authority implementation grabowski_operator_core.
        # Importing the runtime again after python -m reassembles its tool registry.
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            repo, head, digest = self.fixture(home)
            calls = []
            core = types.ModuleType("grabowski_operator_core")

            def deny(capability, **scope):
                calls.append((capability, scope))
                raise PermissionError("test authority denial")

            core._require_operator_mutation = deny
            with (
                patch.object(Path, "home", return_value=home),
                patch.dict(sys.modules, {
                    "grabowski_operator": None,
                    "grabowski_operator_core": core,
                }),
                patch.object(sync_apply.resources, "acquire_resources") as acquire,
                patch.object(sync_apply, "_operator_entry_command") as install,
            ):
                result = sync_apply.converge_operator_entry(
                    repo=repo, expected_remote_head=head,
                    expected_physical_identity_sha256=digest,
                    remote_target="https://github.com/heimgewebe/heim-pc.git",
                    runner=git, remote_head_reader=lambda *_: head,
                )
            self.assertEqual([("terminal_execute", {
                "path": str(repo), "repo": str(repo),
            })], calls)
            self.assertEqual("blocked", result["status"])
            self.assertEqual("PermissionError", result["error_class"])
            self.assertFalse(result["effect_started"])
            acquire.assert_not_called()
            install.assert_not_called()

    def test_lifecycle_rejects_noncanonical_checkout_or_remote(self):
        home = Path("/home/lifecycle-test")
        canonical = home / "repos/heim-pc"
        with patch.object(Path, "home", return_value=home):
            for repo, branch, remote, url in (
                (home / "repos/foreign", "main", "origin", "https://github.com/heimgewebe/heim-pc.git"),
                (canonical, "other", "origin", "https://github.com/heimgewebe/heim-pc.git"),
                (canonical, "main", "foreign", "https://github.com/heimgewebe/heim-pc.git"),
                (canonical, "main", "origin", "https://github.com/foreign/heim-pc.git"),
            ):
                with self.subTest(repo=repo, branch=branch, remote=remote, url=url):
                    with self.assertRaises(sync_apply.PostMergeSyncApplyError):
                        sync_apply.validate_operator_entry_lifecycle(
                            repo=repo, target_branch=branch, remote=remote, remote_target=url,
                        )

    def test_grip_preserves_git_only_path_and_reports_projection_failure_separately(self):
        import grabowski_grips as grips

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            repo, head, digest = self.fixture(home)
            params = {
                "repo": str(repo), "target_branch": "main",
                "expected_local_head": head, "expected_remote_head": head,
                "expected_physical_identity_sha256": digest,
                "confirmation": sync_apply.CONFIRMATION,
            }
            spec = grips.GRIP_SPECS["post-merge-sync-apply"]
            for case in ("git-only", "lifecycle", "failed-git", "invalid"):
                with self.subTest(case=case):
                    output = {
                        "receipt_status": "blocked" if case == "failed-git" else "passed",
                        "state": "dirty_checkout" if case == "failed-git" else "already_synced",
                        "post_state_verified": case != "failed-git",
                        "retry_authorized": False,
                    }
                    requested = dict(params)
                    if case != "git-only":
                        requested["lifecycle"] = (
                            "foreign" if case == "invalid" else sync_apply.OPERATOR_ENTRY_LIFECYCLE
                        )
                    with (
                        patch.object(Path, "home", return_value=home),
                        patch.object(grips, "_physical_checkout_identity",
                                     return_value={"physical_identity_sha256": digest}),
                        patch.object(grips, "_validate_remote_materialization_target",
                                     return_value="https://github.com/heimgewebe/heim-pc.git"),
                        patch.object(sync_apply, "apply", return_value=output) as sync,
                        patch.object(sync_apply, "converge_operator_entry", return_value={
                            "status": "failed", "state": "outcome_unknown",
                            "effect_started": True, "readback_required": True,
                        }) as projection,
                    ):
                        if case == "invalid":
                            with self.assertRaises(grips.GripPreflightError):
                                grips._run_post_merge_sync_apply(spec, requested, {"checks": []}, git)
                            sync.assert_not_called()
                        else:
                            result = grips._run_post_merge_sync_apply(spec, requested, {"checks": []}, git)
                            if case == "lifecycle":
                                projection.assert_called_once()
                                self.assertEqual("passed", result["git_sync_receipt_status"])
                                self.assertEqual("already_synced", result["git_sync_state"])
                                self.assertEqual("outcome_unknown", result["state"])
                                self.assertEqual("failed", result["receipt_status"])
                                self.assertTrue(result["readback_required"])
                                self.assertTrue(result["effect_started"])
                                self.assertTrue(result["git_sync_post_state_verified"])
                                self.assertFalse(result["post_state_verified"])
                            else:
                                projection.assert_not_called()
                        if case != "lifecycle":
                            projection.assert_not_called()


if __name__ == "__main__":
    unittest.main()
