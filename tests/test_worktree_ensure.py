from __future__ import annotations

from contextlib import contextmanager, closing
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class _FakeFastMCP:
    def __init__(self, *args, **kwargs):
        pass

    def tool(self, *args, **kwargs):
        return lambda function: function


class _FakeToolAnnotations:
    def __init__(self, **kwargs):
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

import grabowski_checkouts as checkouts
import grabowski_grips as grips
import grabowski_worktree_ensure as worktree_ensure


class WorktreeEnsureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self._git(self.repo, "init", "-b", "main")
        self._git(self.repo, "config", "user.email", "tests@example.invalid")
        self._git(self.repo, "config", "user.name", "Grabowski Tests")
        (self.repo / "README.md").write_text("fixture\n", encoding="utf-8")
        self._git(self.repo, "add", "README.md")
        self._git(self.repo, "commit", "-m", "fixture")
        self.head = self._git(self.repo, "rev-parse", "HEAD").stdout.strip()
        self.worktree_root = self.root / "worktrees"
        self.worktree_root.mkdir()
        self.receipt_root = self.root / "receipts"
        self.checkout_state = self.root / "checkout-state"
        self.checkout_patches = [
            patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(self.root / "adler-default")}),
            patch.object(
                checkouts,
                "MAX_ACTIVE_CHECKOUTS_PER_REPO",
                checkouts.DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO,
            ),
            patch.object(checkouts, "CHECKOUT_DB", self.checkout_state / "checkouts.sqlite3"),
            patch.object(checkouts, "CHECKOUT_LOCK", self.checkout_state / "checkouts.lock"),
            patch.object(checkouts, "ARCHIVE_ROOT", self.checkout_state / "archives"),
            patch.object(
                checkouts.resources,
                "RESOURCE_DB",
                self.checkout_state / "resources.sqlite3",
            ),
            patch.object(
                checkouts.tasks,
                "TASK_DB",
                self.checkout_state / "tasks.sqlite3",
            ),
        ]
        for checkout_patch in self.checkout_patches:
            checkout_patch.start()
            self.addCleanup(checkout_patch.stop)
        self.owner = "test-owner"
        self.retention_until = int(time.time()) + 2 * 24 * 60 * 60
        self.friction_events: list[dict[str, object]] = []
        self.friction_closeouts: list[dict[str, object]] = []

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _git(cwd: Path, *argv: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(cwd), *argv],
            check=True,
            text=True,
            capture_output=True,
        )

    def _parameters(
        self,
        *,
        key: str = "worktree-case-1",
        branch: str = "feat/worktree-case",
        target: Path | None = None,
        owner: str | None = None,
    ) -> dict[str, object]:
        return {
            "repo": str(self.repo),
            "base_head": self.head,
            "branch": branch,
            "target_path": str(target or (self.worktree_root / "case")),
            "lease_owner_id": owner or self.owner,
            "purpose": "implement the bound checkout test",
            "retention_until_unix": self.retention_until,
            "source_kind": "bureau_task",
            "source_id": "STORAGE-LIFECYCLE-V1-T003",
            "artifact_class": "operator_worktree",
            "idempotency_key": key,
        }

    def _lease(self, resource_key: str) -> dict[str, object]:
        return {
            "resource_key": resource_key,
            "owner_id": self.owner,
            "expires_at_unix": int(time.time()) + 3600,
        }

    def _record_live_writer_lease(self, checkout_path: Path) -> None:
        now = int(time.time())
        with closing(checkouts.resources._database()) as connection, connection:
            connection.execute(
                "INSERT INTO leases(resource_key, owner_id, purpose, "
                "acquired_at_unix, updated_at_unix, expires_at_unix, "
                "metadata_sha256, metadata_json, reclaimed_from_owner) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                (
                    f"path:{checkout_path}", self.owner, "active writer fixture",
                    now, now, now + 3600, "a" * 64, "{}",
                ),
            )
            connection.commit()

    def _isolation_admission(
        self, parameters: dict[str, object]
    ) -> dict[str, object]:
        scope = {
            "target_path": str(parameters["target_path"]),
            "branch": str(parameters["branch"]),
        }
        signal = {
            "code": "unrelated-dirty-worktree",
            "path": str(self.worktree_root / "foreign"),
        }
        evidence_material = {
            "schema_version": 1,
            "kind": "grabowski.repository_work_isolation_evidence",
            "scope_identity": scope,
            "signals": [signal],
            "signal_codes": ["unrelated-dirty-worktree"],
            "nonconflict_verified": True,
            "does_not_establish": [
                "mutation authority",
                "cleanup authority over unrelated work",
                "absence of later semantic or merge conflicts",
            ],
        }
        evidence = {
            **evidence_material,
            "evidence_sha256": worktree_ensure.work_admission._digest(
                evidence_material
            ),
        }
        material = {
            "decision": "isolate_and_execute",
            "scope_mode": "exact_checkout",
            "scope_identity": scope,
            "blockers": [],
            "blocker_codes": [],
            "isolation_signals": [signal],
            "isolation_evidence": evidence,
        }
        return {
            **material,
            "assessment_sha256": worktree_ensure.work_admission._digest(material),
        }

    def _record_friction(self, **kwargs: object) -> dict[str, object]:
        event_id = f"event-{len(self.friction_events) + 1}"
        event = {"event_id": event_id, "recorded": True, **kwargs}
        self.friction_events.append(event)
        return event

    def _resolve_friction(self, **kwargs: object) -> dict[str, object]:
        closeout = {"resolved": True, **kwargs}
        self.friction_closeouts.append(closeout)
        return closeout

    def _ensure(
        self,
        parameters: dict[str, object],
        *,
        runner=grips._default_command_runner,
        inspect_lease=None,
        assess_admission=None,
    ) -> dict[str, object]:
        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ):
            return worktree_ensure.ensure_worktree(
                parameters,
                runner,
                inspect_lease or self._lease,
                record_friction=self._record_friction,
                resolve_friction=self._resolve_friction,
                assess_admission=assess_admission,
            )

    def test_creation_contract_rejects_missing_explicit_lifecycle_fields(self) -> None:
        for missing in (
            "purpose",
            "retention_until_unix",
            "source_kind",
            "source_id",
            "artifact_class",
        ):
            parameters = self._parameters(key=f"missing-{missing}")
            parameters.pop(missing)
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(
                    worktree_ensure.WorktreeEnsurePreflight, missing
                ):
                    self._ensure(parameters)
                self.assertFalse(Path(str(parameters["target_path"])).exists())

    def test_creation_rejects_automation_source_without_terminal_evidence_contract(self) -> None:
        parameters = self._parameters(key="automation-source-rejected")
        parameters["source_kind"] = "automation"
        parameters["source_id"] = "bureau-frontier-entblockung-20260806T1519Z"
        with self.assertRaisesRegex(
            worktree_ensure.WorktreeEnsurePreflight,
            "no immutable terminal evidence observer",
        ):
            self._ensure(parameters)
        self.assertFalse(Path(str(parameters["target_path"])).exists())


    def test_work_lane_source_is_accepted_as_terminal_evidence_capable(self) -> None:
        parameters = self._parameters(
            key="work-lane-source",
            branch="feat/work-lane-source",
            target=self.worktree_root / "work-lane-source",
        )
        parameters["source_kind"] = "work_lane"
        parameters["source_id"] = "a" * 32
        created = self._ensure(parameters)
        self.assertEqual(created["result_state"], "CREATED")
        self.assertEqual(created["lifecycle"]["source"], {"kind": "work_lane", "id": "a" * 32})

    def test_real_git_toplevel_output_with_trailing_newline_is_accepted(self) -> None:
        parameters = self._parameters(
            key="real-git-root-newline",
            branch="feat/real-git-root-newline",
            target=self.worktree_root / "real-git-root-newline",
        )

        def newline_runner(repo: Path, argv: list[str]) -> dict[str, object]:
            result = dict(grips._default_command_runner(repo, argv))
            if argv == ["rev-parse", "--show-toplevel"] and result.get("returncode") == 0:
                result["stdout"] = str(result.get("stdout", "")).rstrip("\n") + "\n"
            return result

        created = self._ensure(parameters, runner=newline_runner)
        self.assertEqual(created["result_state"], "CREATED")
        self.assertTrue(Path(str(parameters["target_path"])).is_dir())

    def test_verified_isolated_admission_is_bound_before_worktree_mutation(self) -> None:
        parameters = self._parameters(
            key="verified-isolation",
            branch="feat/verified-isolation",
            target=self.worktree_root / "verified-isolation",
        )
        admission = self._isolation_admission(parameters)
        result = self._ensure(
            parameters, assess_admission=lambda **_kwargs: admission
        )
        self.assertEqual(result["result_state"], "CREATED")
        self.assertEqual(result["work_admission"], admission)
        self.assertTrue(
            worktree_ensure.work_admission.has_verified_isolation_evidence(
                result["work_admission"]
            )
        )

    def test_tampered_isolated_admission_fails_before_git_mutation(self) -> None:
        parameters = self._parameters(
            key="tampered-isolation",
            branch="feat/tampered-isolation",
            target=self.worktree_root / "tampered-isolation",
        )
        admission = self._isolation_admission(parameters)
        admission["isolation_evidence"] = {
            **admission["isolation_evidence"],
            "nonconflict_verified": False,
        }
        with self.assertRaisesRegex(
            worktree_ensure.WorktreeEnsurePreflight,
            "valid nonconflict evidence",
        ):
            self._ensure(parameters, assess_admission=lambda **_kwargs: admission)
        self.assertFalse(Path(str(parameters["target_path"])).exists())
        self.assertNotEqual(
            self._git(self.repo, "branch", "--list", str(parameters["branch"])).stdout.strip(),
            str(parameters["branch"]),
        )

    def test_idle_retained_checkouts_do_not_block_twenty_four_disjoint_worktrees(self) -> None:
        self.assertEqual(
            checkouts._configured_active_checkout_limit({}),
            checkouts.DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO,
        )
        self.assertEqual(checkouts.DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO, 16)

        def allow_admission(**_kwargs: object) -> dict[str, object]:
            return {"decision": "allow", "blocker_codes": []}

        receipts = []
        with patch.object(
            checkouts,
            "MAX_ACTIVE_CHECKOUTS_PER_REPO",
            checkouts.DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO,
        ):
            for index in range(24):
                parameters = self._parameters(
                    key=f"parallel-{index:02d}",
                    branch=f"feat/parallel-{index:02d}",
                    target=self.worktree_root / f"parallel-{index:02d}",
                )
                receipts.append(
                    self._ensure(parameters, assess_admission=allow_admission)
                )
            capacity = checkouts.active_capacity_projection(self.repo)

        self.assertEqual(
            [receipt["result_state"] for receipt in receipts],
            ["CREATED"] * 24,
        )
        self.assertEqual(capacity["configured_limit"], 16)
        self.assertEqual(capacity["effective_capacity"], 16)
        self.assertEqual(capacity["raw_active_rows"], 24)
        self.assertEqual(capacity["retained_without_live_lease_rows"], 24)
        self.assertEqual(capacity["used"], 0)
        self.assertEqual(capacity["free"], 16)
        self.assertFalse(capacity["saturated"])
        self.assertIsNone(capacity["limiting_reason"])
        self.assertEqual(
            len({Path(str(receipt["post_state"]["target_path"])) for receipt in receipts}),
            24,
        )

    def test_active_limit_blocks_new_growth_without_deleting_existing_checkout(self) -> None:
        first = self._parameters(
            key="limit-first",
            branch="feat/limit-first",
            target=self.worktree_root / "limit-first",
        )
        second = self._parameters(
            key="limit-second",
            branch="feat/limit-second",
            target=self.worktree_root / "limit-second",
        )
        def allow_admission(**_kwargs: object) -> dict[str, object]:
            return {"decision": "allow", "blocker_codes": []}

        with patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 1):
            created = self._ensure(first, assess_admission=allow_admission)
            self._record_live_writer_lease(Path(str(first["target_path"])))
            blocked = self._ensure(second, assess_admission=allow_admission)

        self.assertEqual(created["result_state"], "CREATED")
        self.assertEqual(blocked["result_state"], "NOT_ACCEPTED")
        self.assertEqual(blocked["error_class"], "CHECKOUT_CAPACITY_SATURATED")
        self.assertIn("active checkout limit", blocked["error"])
        self.assertEqual(
            blocked["checkout_capacity"],
            {
                "schema_version": 1,
                "available": True,
                "configured_limit": 1,
                "effective_capacity": 1,
                "used": 1,
                "free": 0,
                "saturated": True,
                "limiting_reason": checkouts.ACTIVE_CHECKOUT_LIMITING_REASON,
                "capacity_semantics": "live_checkout_path_or_branch_leases",
                "does_not_establish": [
                    "checkout_terminality",
                    "checkout_cleanup_eligibility",
                    "execution_resource_pressure",
                ],
            },
        )
        self.assertTrue(Path(str(first["target_path"])).is_dir())
        self.assertFalse(Path(str(second["target_path"])).exists())

    def test_shared_owner_retained_sibling_is_not_an_active_checkout_slot(self) -> None:
        # The same controller owner may have several retained worktrees but a
        # live lease on only one.  Capacity is checkout-keyed, not owner-keyed.
        allow = lambda **_kwargs: {"decision": "allow", "blocker_codes": []}
        first = self._parameters(
            key="shared-owner-first", branch="feat/shared-owner-first",
            target=self.worktree_root / "shared-owner-first",
        )
        sibling = self._parameters(
            key="shared-owner-sibling", branch="feat/shared-owner-sibling",
            target=self.worktree_root / "shared-owner-sibling",
        )
        next_lane = self._parameters(
            key="shared-owner-next", branch="feat/shared-owner-next",
            target=self.worktree_root / "shared-owner-next",
        )
        with patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 2):
            self.assertEqual(self._ensure(first, assess_admission=allow)["result_state"], "CREATED")
            self.assertEqual(self._ensure(sibling, assess_admission=allow)["result_state"], "CREATED")
            self._record_live_writer_lease(Path(str(first["target_path"])))
            capacity = checkouts.active_capacity_projection(self.repo)
            self.assertEqual(capacity["used"], 1)
            self.assertEqual(capacity["retained_without_live_lease_rows"], 1)
            allowed = self._ensure(next_lane, assess_admission=allow)
        self.assertEqual(allowed["result_state"], "CREATED")
        self.assertTrue(Path(str(sibling["target_path"])).exists())
        self.assertTrue(Path(str(first["target_path"])).exists())

    def test_capacity_error_without_projection_proof_keeps_generic_rejection(self) -> None:
        parameters = self._parameters(
            key="limit-unproved",
            branch="feat/limit-unproved",
            target=self.worktree_root / "limit-unproved",
        )
        lifecycle_error = RuntimeError(
            "Per-repository active checkout limit reached: active=8 limit=8"
        )
        with (
            patch.object(
                worktree_ensure,
                "_reserve_input_lifecycle",
                side_effect=lifecycle_error,
            ),
            patch.object(
                checkouts,
                "active_capacity_projection",
                side_effect=RuntimeError("projection unavailable"),
            ),
        ):
            blocked = self._ensure(parameters)

        self.assertEqual(blocked["result_state"], "NOT_ACCEPTED")
        self.assertEqual(blocked["error_class"], "CHECKOUT_LIFECYCLE_REJECTED")
        self.assertNotIn("checkout_capacity", blocked)
        self.assertFalse(Path(str(parameters["target_path"])).exists())

    def test_unrelated_lifecycle_rejection_is_not_capacity_saturation(self) -> None:
        parameters = self._parameters(
            key="limit-unrelated",
            branch="feat/limit-unrelated",
            target=self.worktree_root / "limit-unrelated",
        )
        with patch.object(
            worktree_ensure,
            "_reserve_input_lifecycle",
            side_effect=RuntimeError("checkout lifecycle binding drift"),
        ):
            blocked = self._ensure(parameters)

        self.assertEqual(blocked["result_state"], "NOT_ACCEPTED")
        self.assertEqual(blocked["error_class"], "CHECKOUT_LIFECYCLE_REJECTED")
        self.assertNotIn("checkout_capacity", blocked)
        self.assertFalse(Path(str(parameters["target_path"])).exists())

    def test_expired_missing_active_binding_does_not_consume_creation_capacity(self) -> None:
        missing = self.worktree_root / "expired-missing"
        common_dir = checkouts._git_common_dir(self.repo)
        checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=missing,
            owner_id=self.owner,
            purpose="retain missing lifecycle evidence",
            source_kind="bureau_task",
            source_id="STORAGE-LIFECYCLE-V1-T003",
            artifact_class="operator_worktree",
            retention_until_unix=self.retention_until,
            expected_head=self.head,
            expected_branch="feat/expired-missing",
        )
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (int(time.time()) - 1, checkouts._checkout_key(common_dir, missing)),
            )
            connection.commit()

        second = self._parameters(
            key="limit-after-expired-missing",
            branch="feat/limit-after-expired-missing",
            target=self.worktree_root / "limit-after-expired-missing",
        )
        with patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 1):
            created = self._ensure(
                second,
                assess_admission=lambda **_kwargs: {"decision": "allow", "blocker_codes": []},
            )

        self.assertEqual(created["result_state"], "CREATED")
        self.assertTrue(Path(str(second["target_path"])).is_dir())

    def test_expired_missing_binding_cannot_reactivate_when_capacity_is_full(self) -> None:
        first = self.worktree_root / "expired-first"
        second = self.worktree_root / "active-second"
        common_dir = checkouts._git_common_dir(self.repo)
        first_contract = {
            "repo_common_dir": common_dir,
            "repo_path": self.repo,
            "checkout_path": first,
            "owner_id": self.owner,
            "purpose": "retain missing lifecycle evidence",
            "source_kind": "bureau_task",
            "source_id": "STORAGE-LIFECYCLE-V1-T003",
            "artifact_class": "operator_worktree",
            "retention_until_unix": self.retention_until,
            "expected_head": self.head,
            "expected_branch": "feat/expired-first",
        }
        checkouts._reserve_checkout_lifecycle(**first_contract)
        first.mkdir()
        first.rmdir()
        first_key = checkouts._checkout_key(common_dir, first)
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (int(time.time()) - 1, first_key),
            )
            connection.commit()

        with patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 1):
            checkouts._reserve_checkout_lifecycle(
                repo_common_dir=common_dir,
                repo_path=self.repo,
                checkout_path=second,
                owner_id=self.owner,
                purpose="retain second lifecycle evidence",
                source_kind="bureau_task",
                source_id="STORAGE-LIFECYCLE-V1-T004",
                artifact_class="operator_worktree",
                retention_until_unix=self.retention_until,
                expected_head=self.head,
                expected_branch="feat/active-second",
            )
            self._record_live_writer_lease(second)
            with self.assertRaisesRegex(RuntimeError, "active checkout limit"):
                checkouts._reserve_checkout_lifecycle(**first_contract)

        bindings = checkouts._lifecycle_bindings(
            [checkouts._checkout_key(common_dir, second)]
        )
        self.assertEqual(bindings[checkouts._checkout_key(common_dir, second)]["phase"], "active")
        self.assertTrue(first_key in checkouts._lifecycle_bindings([first_key]))

    def test_expired_existing_active_binding_does_not_consume_creation_capacity(self) -> None:
        existing = self.worktree_root / "expired-existing"
        common_dir = checkouts._git_common_dir(self.repo)
        checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=existing,
            owner_id=self.owner,
            purpose="retain existing lifecycle evidence",
            source_kind="bureau_task",
            source_id="STORAGE-LIFECYCLE-V1-T003",
            artifact_class="operator_worktree",
            retention_until_unix=self.retention_until,
            expected_head=self.head,
            expected_branch="feat/expired-existing",
        )
        existing.mkdir()
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (int(time.time()) - 1, checkouts._checkout_key(common_dir, existing)),
            )
            connection.commit()

        second = self._parameters(
            key="limit-after-expired-existing",
            branch="feat/limit-after-expired-existing",
            target=self.worktree_root / "limit-after-expired-existing",
        )
        with patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 1):
            created = self._ensure(
                second,
                assess_admission=lambda **_kwargs: {"decision": "allow", "blocker_codes": []},
            )

        self.assertEqual(created["result_state"], "CREATED")
        self.assertTrue(Path(str(second["target_path"])).is_dir())
        self.assertTrue(existing.is_dir())

    def test_expired_existing_checkout_path_remains_a_conflict(self) -> None:
        first = self._parameters(
            key="expired-path-owner",
            branch="feat/expired-path-owner",
            target=self.worktree_root / "expired-path-owner",
        )
        with patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 1):
            created = self._ensure(
                first,
                assess_admission=lambda **_kwargs: {"decision": "allow", "blocker_codes": []},
            )
        self.assertEqual(created["result_state"], "CREATED")
        common_dir = checkouts._git_common_dir(self.repo)
        first_key = checkouts._checkout_key(common_dir, Path(str(first["target_path"])))
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (int(time.time()) - 1, first_key),
            )
            connection.commit()

        reuse = self._parameters(
            key="expired-path-reuse",
            branch="feat/expired-path-reuse",
            target=Path(str(first["target_path"])),
        )
        result = self._ensure(
            reuse,
            assess_admission=lambda **_kwargs: {"decision": "allow", "blocker_codes": []},
        )
        self.assertEqual(result["result_state"], "CONFLICT")
        self.assertEqual(result["error_class"], "WORKTREE_CONFLICT")
        self.assertTrue(Path(str(first["target_path"])).is_dir())

    def test_expired_broken_symlink_active_binding_does_not_consume_creation_capacity(self) -> None:
        broken_symlink = self.worktree_root / "expired-broken-symlink"
        common_dir = checkouts._git_common_dir(self.repo)
        checkouts._reserve_checkout_lifecycle(
            repo_common_dir=common_dir,
            repo_path=self.repo,
            checkout_path=broken_symlink,
            owner_id=self.owner,
            purpose="retain broken symlink lifecycle evidence",
            source_kind="bureau_task",
            source_id="STORAGE-LIFECYCLE-V1-T003",
            artifact_class="operator_worktree",
            retention_until_unix=self.retention_until,
            expected_head=self.head,
            expected_branch="feat/expired-broken-symlink",
        )
        broken_symlink.symlink_to(self.worktree_root / "missing-worktree", target_is_directory=True)
        with checkouts._database() as connection:
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? WHERE checkout_key=?",
                (int(time.time()) - 1, checkouts._checkout_key(common_dir, broken_symlink)),
            )
            connection.commit()

        second = self._parameters(
            key="limit-after-expired-broken-symlink",
            branch="feat/limit-after-expired-broken-symlink",
            target=self.worktree_root / "limit-after-expired-broken-symlink",
        )
        with patch.object(checkouts, "MAX_ACTIVE_CHECKOUTS_PER_REPO", 1):
            created = self._ensure(
                second,
                assess_admission=lambda **_kwargs: {"decision": "allow", "blocker_codes": []},
            )

        self.assertEqual(created["result_state"], "CREATED")
        self.assertTrue(Path(str(second["target_path"])).is_dir())
        self.assertTrue(os.path.lexists(broken_symlink))

    def test_creation_holds_checkout_operation_lock_during_worktree_add(self) -> None:
        parameters = self._parameters(key="serialized-worktree-add")
        state = {"held": False}
        saw_add = {"value": False}

        @contextmanager
        def operation_lock():
            self.assertFalse(state["held"])
            state["held"] = True
            try:
                yield
            finally:
                state["held"] = False

        def runner(cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[:2] == ["worktree", "add"]:
                saw_add["value"] = True
                self.assertTrue(state["held"])
            return grips._default_command_runner(cwd, argv)

        with patch.object(
            checkouts,
            "_operation_lock",
            operation_lock,
        ):
            created = self._ensure(parameters, runner=runner)

        self.assertEqual(created["result_state"], "CREATED")
        self.assertTrue(saw_add["value"])
        self.assertFalse(state["held"])

    def test_creates_and_replays_same_durable_result(self) -> None:
        parameters = self._parameters()
        created = self._ensure(parameters)
        replayed = self._ensure(parameters)

        self.assertEqual(created["result_state"], "CREATED")
        self.assertFalse(created["replayed"])
        self.assertEqual(replayed["result_state"], "CREATED")
        self.assertTrue(replayed["replayed"])
        self.assertEqual(
            created["durable_receipt_sha256"], replayed["durable_receipt_sha256"]
        )
        self.assertEqual(self._git(Path(parameters["target_path"]), "rev-parse", "HEAD").stdout.strip(), self.head)
        self.assertEqual(self.friction_events, [])
        lifecycle = created["lifecycle"]
        self.assertEqual(lifecycle["owner_id"], self.owner)
        self.assertEqual(
            lifecycle["task"],
            {"kind": "worktree_ensure", "id": "worktree-ensure:worktree-case-1"},
        )
        self.assertEqual(lifecycle["purpose"], "implement the bound checkout test")
        self.assertEqual(
            lifecycle["source"],
            {"kind": "bureau_task", "id": "STORAGE-LIFECYCLE-V1-T003"},
        )
        self.assertEqual(lifecycle["artifact_class"], "operator_worktree")
        self.assertEqual(
            lifecycle["limit"]["maximum"],
            checkouts.DEFAULT_MAX_ACTIVE_CHECKOUTS_PER_REPO,
        )
        self.assertEqual(lifecycle["expected_head"], self.head)
        self.assertEqual(lifecycle["expected_branch"], "feat/worktree-case")
        physical = lifecycle["physical_checkout"]
        self.assertEqual(physical["root"]["path"], str(Path(parameters["target_path"])))
        self.assertEqual(
            physical["common_dir"]["path"],
            str(self.repo / ".git"),
        )
        expected_git_dir = self._git(
            Path(parameters["target_path"]),
            "rev-parse",
            "--absolute-git-dir",
        ).stdout.strip()
        self.assertEqual(physical["git_dir"]["path"], expected_git_dir)
        self.assertRegex(physical["physical_identity_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(lifecycle["terminal_decision"], "retain")
        self.assertFalse(lifecycle["automatic_cleanup_authorized"])
        self.assertEqual(replayed["lifecycle"]["checkout_key"], lifecycle["checkout_key"])
        self.assertEqual(created["lifecycle_integrity"]["source"], "durable_receipt")
        self.assertTrue(created["lifecycle_integrity"]["bound_to_durable_receipt"])
        self.assertEqual(
            created["lifecycle_integrity"]["sha256"],
            worktree_ensure._sha256_json(lifecycle),
        )
        stored = checkouts._retention_records([lifecycle["checkout_key"]])
        self.assertEqual(stored[lifecycle["checkout_key"]]["owner_id"], self.owner)

    def test_post_create_reuses_exact_lifecycle_reservation(self) -> None:
        parameters = self._parameters()
        actual_reserve = checkouts._reserve_checkout_lifecycle
        reservation_calls = []
        git_add_calls = []

        def reserve_once(**kwargs):
            if reservation_calls:
                raise checkouts.resources.ResourceSchemaInventoryChanged(
                    "simulated inventory churn after Git create"
                )
            result = actual_reserve(**kwargs)
            reservation_calls.append(result)
            return result

        def runner(repo, argv):
            if argv[:2] == ["worktree", "add"]:
                git_add_calls.append(tuple(argv))
            return grips._default_command_runner(repo, argv)

        with patch.object(checkouts, "_reserve_checkout_lifecycle", side_effect=reserve_once):
            created = self._ensure(parameters, runner=runner)
            replay = self._ensure(parameters, runner=runner)
        self.assertEqual(created["result_state"], "CREATED")
        self.assertEqual(created["lifecycle"]["identity"]["state"], "active")
        self.assertEqual(replay["durable_receipt_sha256"], created["durable_receipt_sha256"])
        self.assertEqual(len(reservation_calls), 1)
        self.assertEqual(len(git_add_calls), 1)
        self.assertEqual(
            self._git(Path(parameters["target_path"]), "rev-parse", "HEAD").stdout.strip(),
            self.head,
        )

    def test_interrupted_work_lane_recovers_post_create_inventory_failure(self) -> None:
        import grabowski_work_acquire as work_acquire

        target = self.worktree_root / "interrupted-lane"
        parameters = {
            "source_kind": "bureau_task",
            "source_id": "STORAGE-LIFECYCLE-V1-T003",
            "controller_actor": "test-controller",
            "repo": str(self.repo),
            "base_head": self.head,
            "branch": "topic-interrupted",
            "target_path": str(target),
            "purpose": "verify exact post-create recovery",
            "retention_until_unix": self.retention_until,
            "idempotency_key": "outer-interrupted",
        }
        now = int(time.time())
        live_leases = {}
        acquire_calls = []
        git_add_calls = []

        def acquire(owner, keys, **kwargs):
            acquire_calls.append(tuple(keys))
            for key in keys:
                live_leases[key] = {
                    "resource_key": key, "owner_id": owner,
                    "purpose": parameters["purpose"],
                    "acquired_at_unix": now, "updated_at_unix": now,
                    "expires_at_unix": now + 1800, "metadata_sha256": "d" * 64,
                }
            return {
                "owner_id": owner, "leases": [dict(live_leases[k]) for k in keys],
                "preserved": [], "reclaimed": [], "bureau_contract": None,
            }

        def runner(repo, argv):
            if argv[:2] == ["worktree", "add"]:
                git_add_calls.append(tuple(argv))
            return grips._default_command_runner(repo, argv)

        def release(*args, **kwargs):
            self.fail("recovery must not release the original acquired leases")

        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": lambda key: live_leases.get(key),
            "runner": runner,
        }
        original_bind = worktree_ensure._bind_checkout_lifecycle
        bind_calls = []

        def fail_once(*args, **kwargs):
            bind_calls.append(True)
            if len(bind_calls) == 1:
                raise checkouts.resources.ResourceSchemaInventoryChanged(
                    "simulated inventory churn after verified Git creation"
                )
            return original_bind(*args, **kwargs)

        with patch.dict(os.environ, {
            "GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes"),
            "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
            "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler"),
        }), patch.object(
            worktree_ensure, "_bind_checkout_lifecycle", side_effect=fail_once,
        ):
            first = work_acquire.acquire_work(parameters, **kwargs)
            self.assertEqual("outcome_unknown", first["state"], first)
            self.assertEqual("ResourceSchemaInventoryChanged", first["error_class"])
            self.assertEqual(self.head, self._git(target, "rev-parse", "HEAD").stdout.strip())
            inner = json.loads(next(self.receipt_root.glob("*.json")).read_text())
            self.assertEqual("intent", inner["state"])
            self.assertIn("verified_post_create", inner)
            before = dict(live_leases)
            key = sorted(live_leases)[0]
            old_lease = dict(live_leases[key])
            for changed in (
                {**old_lease, "owner_id": "foreign-owner"},
                {**old_lease, "updated_at_unix": old_lease["updated_at_unix"] + 1},
            ):
                live_leases[key] = changed
                blocked = work_acquire.acquire_work(parameters, **kwargs)
                self.assertEqual("outcome_unknown", blocked["state"], blocked)
                self.assertEqual(first["receipt_sha256"], blocked["receipt_sha256"])
            live_leases[key] = old_lease
            (target / "dirty.txt").write_text("preserve unsaved content")
            blocked = work_acquire.acquire_work(parameters, **kwargs)
            self.assertEqual("outcome_unknown", blocked["state"], blocked)
            self.assertEqual("preserve unsaved content", (target / "dirty.txt").read_text())
            (target / "dirty.txt").unlink()

            with patch.object(
                checkouts, "_reserve_checkout_lifecycle",
                side_effect=AssertionError("recovery must reuse the original reservation"),
            ):
                recovered = work_acquire.acquire_work(parameters, **kwargs)
            self.assertEqual("ready", recovered["state"], recovered)
            self.assertEqual("CONTINUE_EXISTING", recovered["decision"])
            self.assertEqual(first["lane_id"], recovered["lane_id"])
            self.assertEqual(first["receipt_sha256"],
                             recovered["interrupted_ensure_recovery"]["previous_receipt_sha256"])
            self.assertEqual("active", recovered["worktree_receipt"]["lifecycle"]["identity"]["state"])
            self.assertEqual(before, live_leases)
            self.assertEqual(1, len(acquire_calls))
            self.assertEqual(1, len(git_add_calls))

    def _assert_outer_absent_recovery(self, *, lose_inner_reply=False, lose_outer_before_release=False, release_failure=False):
        import grabowski_work_acquire as work_acquire

        target = self.worktree_root / "absent-outer"
        parameters = {
            "source_kind": "bureau_task", "source_id": "STORAGE-LIFECYCLE-V1-T003",
            "controller_actor": "test-controller", "repo": str(self.repo),
            "base_head": self.head, "branch": "topic-absent-outer",
            "target_path": str(target), "purpose": "verified absence closeout",
            "retention_until_unix": self.retention_until, "idempotency_key": "outer-absent",
        }
        live, calls, releases, adds = {}, [], [], []
        now = int(time.time())

        def acquire(owner, keys, **kwargs):
            calls.append(tuple(keys))
            for key in keys:
                live[key] = {"resource_key": key, "owner_id": owner,
                             "purpose": parameters["purpose"], "acquired_at_unix": now,
                             "updated_at_unix": now, "expires_at_unix": now + 1800,
                             "metadata_sha256": "e" * 64}
            return {"owner_id": owner, "leases": [dict(live[k]) for k in keys],
                    "preserved": [], "reclaimed": [], "bureau_contract": None}

        def runner(repo, argv):
            if argv[:2] == ["worktree", "add"]:
                adds.append(tuple(argv))
            return grips._default_command_runner(repo, argv)

        def release(owner, keys, *, expected_leases):
            releases.append(list(keys))
            self.assertEqual(expected_leases, [work_acquire._lease_snapshot(live[k], owner_id=owner) for k in keys])
            # The inner terminal proof must already be durable before release.
            lane = work_acquire._read_state(next((self.root / "lanes").glob("*.json")))
            self.assertEqual(lane["worktree_receipt"]["error_class"], "VERIFIED_CREATE_ABSENT")
            self.assertIs(lane["effect_observed"], False)
            if release_failure:
                raise RuntimeError("fixture lost compensation response")
            released = [live.pop(k) for k in keys]
            return {"owner_id": owner, "snapshot_guarded": True, "released": released}

        lost = False
        def ensure(*args, **kwargs):
            nonlocal lost
            output = worktree_ensure.ensure_worktree(*args, **kwargs)
            if lose_inner_reply and not lost and output.get("error_class") == "VERIFIED_CREATE_ABSENT":
                lost = True
                raise SystemExit("fixture crash after inner durable receipt")
            return output

        kwargs = dict(acquire_resources_fn=acquire, release_resources_fn=release,
                      inspect_resource_fn=lambda key: live.get(key), runner=runner,
                      ensure_worktree_fn=ensure)
        with patch.dict(os.environ, {
            "GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes"),
            "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
            "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler"),
        }):
            with patch.object(worktree_ensure, "_bind_checkout_lifecycle",
                              side_effect=checkouts.resources.ResourceSchemaInventoryChanged("fixture")):
                first = work_acquire.acquire_work(parameters, **kwargs)
            self.assertEqual(first["state"], "outcome_unknown")
            self._git(self.repo, "worktree", "remove", str(target))
            self._git(self.repo, "branch", "-D", "topic-absent-outer")
            if lose_inner_reply:
                with self.assertRaises(SystemExit):
                    work_acquire.acquire_work(parameters, **kwargs)
                self.assertTrue(lost)
                self.assertFalse(releases)
            if lose_outer_before_release:
                with patch.object(work_acquire, "_compensate_acquisitions",
                                  side_effect=SystemExit("fixture crash before compensation starts")):
                    with self.assertRaises(SystemExit):
                        work_acquire.acquire_work(parameters, **kwargs)
                pending = work_acquire._read_state(next((self.root / "lanes").glob("*.json")))
                self.assertEqual(pending["error_class"], "VERIFIED_CREATE_ABSENT")
                self.assertIsNone(pending["compensation"])
                self.assertFalse(releases)
            result = work_acquire.acquire_work(parameters, **kwargs)
            self.assertEqual(result["state"], "outcome_unknown" if release_failure else "blocked", result)
            self.assertEqual(result["error_class"], "VERIFIED_CREATE_ABSENT")
            self.assertIs(result["effect_observed"], False)
            self.assertEqual(result["worktree_receipt"]["error_class"], "VERIFIED_CREATE_ABSENT")
            self.assertEqual(result["compensation"]["state"], "outcome_unknown" if release_failure else "complete")
            self.assertEqual(bool(live), release_failure)
            replay = work_acquire.acquire_work(parameters, **kwargs)
            self.assertEqual(result["receipt_sha256"], replay["receipt_sha256"])
            self.assertEqual(len(releases), 1)
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(adds), 1)
            self.assertFalse(target.exists())

    def test_outer_absent_creation_compensates_exact_leases(self):
        self._assert_outer_absent_recovery()

    def test_outer_absent_creation_recovers_lost_inner_reply(self):
        self._assert_outer_absent_recovery(lose_inner_reply=True)

    def test_outer_absent_creation_resumes_before_compensation_starts(self):
        self._assert_outer_absent_recovery(lose_outer_before_release=True)

    def test_outer_absent_creation_preserves_proof_on_uncertain_compensation(self):
        self._assert_outer_absent_recovery(release_failure=True)

    def test_recovered_regular_lane_cleanup_requires_verified_create(self) -> None:
        cases = (
            ("a", True, "implementation-worktree", True),
            ("b", False, "implementation-worktree", False),
            ("c", True, "retained-worktree", False),
        )
        for n, verified, artifact_class, cleanup_expected in cases:
            with self.subTest(verified=verified, artifact_class=artifact_class):
                lane_id = n * 32
                self.owner = f"lane:{lane_id}"
                target = self.worktree_root / f"recovery-cleanup-{n}"
                parameters = self._parameters(
                    key=f"work-acquire:{lane_id}",
                    branch=f"feat/recovery-cleanup-{n}",
                    target=target,
                )
                parameters.update(
                    source_kind="work_lane", source_id=lane_id,
                    artifact_class=artifact_class,
                )
                hook = "_bind_checkout_lifecycle" if verified else "_after_worktree_mutation"
                error = (
                    checkouts.resources.ResourceSchemaInventoryChanged("fixture post-create")
                    if verified else SystemExit("fixture pre-proof process loss")
                )
                with patch.dict(os.environ, {
                    "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
                    "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler"),
                }), patch.object(worktree_ensure, hook, side_effect=error):
                    with self.assertRaises(type(error)):
                        worktree_ensure.ensure_worktree(
                            parameters, grips._default_command_runner, self._lease,
                        )
                intent = next(
                    record for path in self.receipt_root.glob("*.json")
                    if (record := json.loads(path.read_text()))["inputs"]["target_path"] == str(target)
                )
                self.assertEqual("intent", intent["state"])
                self.assertIs("verified_post_create" in intent, verified)
                with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(self.root / "adler")}):
                    recovered = self._ensure(parameters)
                    replayed = self._ensure(parameters)
                self.assertEqual("CREATED", recovered["result_state"])
                self.assertTrue(recovered["recovered_after_interruption"])
                self.assertIs(
                    recovered["lifecycle"]["automatic_cleanup_authorized"], cleanup_expected,
                )
                self.assertIs(
                    replayed["lifecycle"]["automatic_cleanup_authorized"], cleanup_expected,
                )
                self.assertEqual(recovered["durable_receipt_sha256"], replayed["durable_receipt_sha256"])
                self.assertEqual(self.head, self._git(target, "rev-parse", "HEAD").stdout.strip())

    def test_readback_only_without_existing_effect_never_creates_checkout(self) -> None:
        parameters = self._parameters(key="readback-only")
        with patch.dict(os.environ, {
            "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
        }):
            with self.assertRaisesRegex(worktree_ensure.WorktreeEnsureAction,
                                        "no verified existing worktree effect"):
                worktree_ensure.ensure_worktree(
                    parameters, grips._default_command_runner, self._lease,
                    recover_existing_only=True,
                )
        self.assertFalse(Path(parameters["target_path"]).exists())

    def test_readback_only_refuses_replaced_or_aborted_verified_checkout(self) -> None:
        for change in ("replace", "abort"):
            with self.subTest(change=change):
                target = self.worktree_root / change
                parameters = self._parameters(key=change, branch="topic-" + change, target=target)
                with patch.dict(os.environ, {
                    "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
                }), patch.object(
                    worktree_ensure, "_bind_checkout_lifecycle",
                    side_effect=checkouts.resources.ResourceSchemaInventoryChanged("fixture"),
                ):
                    with self.assertRaises(checkouts.resources.ResourceSchemaInventoryChanged):
                        worktree_ensure.ensure_worktree(
                            parameters, grips._default_command_runner, self._lease
                        )
                receipt = next(
                    json.loads(path.read_text()) for path in self.receipt_root.glob("*.json")
                    if json.loads(path.read_text())["inputs"]["target_path"] == str(target)
                )
                proof = receipt["verified_post_create"]
                if change == "replace":
                    self._git(self.repo, "worktree", "remove", str(target))
                    self._git(self.repo, "worktree", "add", str(target), "topic-" + change)
                else:
                    worktree_ensure.checkout_identity.abort(
                        proof["reserved_lifecycle"]["identity_reservation"], reason="fixture abort"
                    )
                with patch.dict(os.environ, {
                    "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
                }):
                    with self.assertRaises((RuntimeError, ValueError)):
                        worktree_ensure.ensure_worktree(
                            parameters, grips._default_command_runner, self._lease,
                            recover_existing_only=True,
                        )
                self.assertTrue(target.is_dir())
                self.assertEqual({}, checkouts._retention_records(
                    [proof["reserved_lifecycle"]["checkout_key"]]
                ))

    def test_post_create_drifted_lifecycle_reservation_is_not_overwritten(self) -> None:
        parameters = self._parameters()
        target = Path(parameters["target_path"])
        drifted = []

        def drift_after_git_create():
            self.assertTrue(target.is_dir())
            with closing(checkouts._database()) as connection, connection:
                connection.execute(
                    "UPDATE lifecycle_bindings SET purpose=? WHERE checkout_path=?",
                    ("changed lifecycle fixture", str(target)),
                )
                row = connection.execute(
                    "SELECT * FROM lifecycle_bindings WHERE checkout_path=?", (str(target),)
                ).fetchone()
                self.assertIsNotNone(row)
                drifted.append(checkouts._lifecycle_public(row))

        with patch.object(
            worktree_ensure, "_after_worktree_mutation", side_effect=drift_after_git_create
        ):
            with self.assertRaisesRegex(
                worktree_ensure.WorktreeEnsureAction, "lifecycle reservation changed"
            ):
                self._ensure(parameters)
        self.assertEqual(len(drifted), 1)
        self.assertEqual(
            checkouts._strict_lifecycle_binding(drifted[0]["checkout_key"]), drifted[0]
        )
        self.assertEqual(checkouts._retention_records([drifted[0]["checkout_key"]]), {})
        self.assertTrue(target.is_dir())
        receipts = list(self.receipt_root.glob("*.json"))
        self.assertEqual(len(receipts), 1)
        self.assertEqual(json.loads(receipts[0].read_text())["state"], "intent")

    def test_new_regular_work_lane_has_prospective_cleanup_authority(self) -> None:
        for n, artifact_class, expected in (
            ("a", "implementation-worktree", True),
            ("b", "retained-worktree", False),
        ):
            with self.subTest(artifact_class=artifact_class):
                lane_id = n * 32
                self.owner = f"lane:{lane_id}"
                parameters = self._parameters(
                    key=f"work-acquire:{lane_id}", branch=f"feat/lane-{n}",
                    target=self.worktree_root / n,
                )
                parameters.update(
                    source_kind="work_lane", source_id=lane_id,
                    artifact_class=artifact_class,
                )
                with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(self.root / "adler")}):
                    created = self._ensure(parameters)
                    replay = self._ensure(parameters)
                self.assertEqual("CREATED", created["result_state"])
                self.assertIs(created["lifecycle"]["automatic_cleanup_authorized"], expected)
                self.assertEqual("retain", created["lifecycle"]["terminal_decision"])
                self.assertTrue(replay["replayed"])
                self.assertIs(replay["lifecycle"]["automatic_cleanup_authorized"], expected)
                self.assertEqual(created["durable_receipt_sha256"], replay["durable_receipt_sha256"])
                self.assertTrue(replay["lifecycle_integrity"]["bound_to_durable_receipt"])

    def test_regular_lane_native_hygiene_archives_then_removes_and_keeps_refs(self) -> None:
        import grabowski_work_acquire as work_acquire
        import grabowski_lane_closeout as closeout

        target = self.worktree_root / "native-hygiene"
        params = {
            "source_kind": "direct-user",
            "source_id": "test:native-hygiene",
            "controller_actor": "test:controller",
            "repo": str(self.repo),
            "base_head": self.head,
            "branch": "feat/native-hygiene",
            "target_path": str(target),
            "purpose": "test real ordinary lane lifecycle",
            "retention_until_unix": self.retention_until,
            "idempotency_key": "native-hygiene",
            "ttl_seconds": 1200,
        }
        events = []
        def append(event):
            events.append(dict(event))
            return "c" * 64
        def lookup(event):
            return "c" * 64 if event in events else None
        hygiene = {
            "repo": str(self.repo), "owner_id": "operator:runtime-retention",
            "apply_cleanup": True, "include_terminal_owners": True,
            "allowed_checkout_roots": [str(self.worktree_root)],
            "max_actions": 2,
            "confirmation": grips.WORKTREE_HYGIENE_CONFIRMATION,
        }
        with (
            patch.dict(os.environ, {
                "GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes"),
                "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
                "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler"),
                "GRABOWSKI_OPERATOR_OBLIGATION_ROOT": str(self.root / "obligations"),
            }),
            patch.object(checkouts, "AUTO_SOURCE_CLEANUP_ACTIVITY_LOCK", self.root / "deploy.lock"),
            patch.object(checkouts.operator, "_require_operator_mutation"),
            patch.object(checkouts.operator, "_require_operator_capability"),
            patch.object(checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            patch.object(checkouts.base, "_append_audit"),
            patch.object(checkouts, "_processes_under", return_value=[]),
            patch.object(work_acquire, "_find_terminal_closeout_audit", side_effect=lookup),
        ):
            acquired = work_acquire.acquire_work(params, runner=grips._default_command_runner)
            self.assertEqual("ready", acquired["state"], acquired)
            self.assertTrue(acquired["worktree_receipt"]["lifecycle"]["automatic_cleanup_authorized"])
            active = grips.run_grip("worktree-hygiene-reconcile", hygiene, allow_mutation=True)
            self.assertEqual(0, active["output"]["actions"])
            assessment = closeout.assess(closeout.LaneCloseoutObservation(
                lane_id=acquired["lane_id"], repository=str(self.repo),
                workspace=str(target), branch=params["branch"], base_revision=self.head,
                writer_state="completed", task_active=False, process_active=False,
                lease_active=True, git_dirty=False, head_sha=self.head,
                remote_head_sha=self.head, ahead_commits=0, behind_commits=0,
                no_change_proven=True,
            ))
            terminal = work_acquire.persist_terminal_closeout(
                acquired["lane_id"], assessment,
                expected_receipt_sha256=acquired["receipt_sha256"],
                audit_fn=append, audit_lookup_fn=lookup,
            )
            self.assertEqual("completed_retained", terminal["checkout_lifecycle_closeout"]["state"])
            protected = grips.run_grip("worktree-hygiene-reconcile", hygiene, allow_mutation=True)
            self.assertEqual(0, protected["output"]["actions"])
            self.assertTrue(target.exists())
            with patch.object(time, "time", return_value=self.retention_until + 1):
                archive_result = grips.run_grip("worktree-hygiene-reconcile", hygiene, allow_mutation=True)
                self.assertEqual("passed", archive_result["receipt"]["status"], archive_result["output"])
                self.assertEqual(1, len(archive_result["output"]["archived"]))
                archive = archive_result["output"]["archived"][0]
                refs_before = self._git(self.repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/grabowski").stdout
                self.assertTrue(refs_before.strip())
                self.assertTrue(target.exists())
            with patch.object(time, "time", return_value=archive["cleanup_available_at_unix"] + 1):
                cleanup = grips.run_grip("worktree-hygiene-reconcile", hygiene, allow_mutation=True)
                self.assertEqual("passed", cleanup["receipt"]["status"], cleanup["output"])
                self.assertEqual(1, len(cleanup["output"]["cleaned"]))
            self.assertFalse(target.exists())
            self.assertEqual(refs_before, self._git(self.repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/grabowski").stdout)
            self.assertEqual(self.head, self._git(self.repo, "rev-parse", params["branch"]).stdout.strip())

    def test_success_replay_preflight_readback_is_action_failure(self) -> None:
        parameters = self._parameters(
            key="replay-readback-preflight",
            branch="feat/replay-readback-preflight",
            target=self.worktree_root / "replay-readback-preflight",
        )
        self.assertEqual(self._ensure(parameters)["result_state"], "CREATED")

        with patch.object(
            worktree_ensure,
            "_observe",
            side_effect=worktree_ensure.WorktreeEnsurePreflight(
                "simulated unreadable Git root"
            ),
        ):
            with self.assertRaisesRegex(
                worktree_ensure.WorktreeEnsureAction,
                "durable success replay observation failed",
            ):
                self._ensure(parameters)

    def test_intent_recovery_preflight_readback_is_action_failure(self) -> None:
        parameters = self._parameters(
            key="intent-readback-preflight",
            branch="feat/intent-readback-preflight",
            target=self.worktree_root / "intent-readback-preflight",
        )
        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ), patch.object(
            worktree_ensure,
            "_after_worktree_mutation",
            side_effect=SystemExit("simulated process loss"),
        ):
            with self.assertRaises(SystemExit):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    self._lease,
                    record_friction=self._record_friction,
                    resolve_friction=self._resolve_friction,
                )

        with patch.object(
            worktree_ensure,
            "_observe",
            side_effect=worktree_ensure.WorktreeEnsurePreflight(
                "simulated unreadable Git root"
            ),
        ):
            with self.assertRaisesRegex(
                worktree_ensure.WorktreeEnsureAction,
                "interrupted intent recovery observation failed",
            ):
                self._ensure(parameters)

        receipt_files = list(self.receipt_root.glob("*.json"))
        self.assertEqual(len(receipt_files), 1)
        self.assertEqual(json.loads(receipt_files[0].read_text())["state"], "intent")

    def test_post_mutation_preflight_readback_is_action_failure(self) -> None:
        parameters = self._parameters(
            key="post-mutation-readback-preflight",
            branch="feat/post-mutation-readback-preflight",
            target=self.worktree_root / "post-mutation-readback-preflight",
        )
        real_observe = worktree_ensure._observe
        observation_calls = 0

        def fail_second_observation(inputs, runner):
            nonlocal observation_calls
            observation_calls += 1
            if observation_calls == 2:
                raise worktree_ensure.WorktreeEnsurePreflight(
                    "simulated unreadable Git root"
                )
            return real_observe(inputs, runner)

        with patch.object(
            worktree_ensure, "_observe", side_effect=fail_second_observation
        ):
            with self.assertRaisesRegex(
                worktree_ensure.WorktreeEnsureAction,
                "post-mutation observation failed",
            ):
                self._ensure(parameters)

        self.assertEqual(observation_calls, 2)
        self.assertTrue(Path(str(parameters["target_path"])).is_dir())
        receipt_files = list(self.receipt_root.glob("*.json"))
        self.assertEqual(len(receipt_files), 1)
        self.assertEqual(json.loads(receipt_files[0].read_text())["state"], "intent")

    def test_legacy_success_replay_marks_lifecycle_as_unbound_projection(self) -> None:
        parameters = self._parameters(key="legacy-success")
        created = self._ensure(parameters)
        receipt_path = Path(created["durable_receipt_path"])
        record = json.loads(receipt_path.read_text(encoding="utf-8"))
        record.pop("lifecycle")
        worktree_ensure._write_receipt(receipt_path, record)
        legacy_record = json.loads(receipt_path.read_text(encoding="utf-8"))
        legacy_receipt_sha256 = legacy_record["receipt_sha256"]

        replayed = self._ensure(parameters)

        self.assertEqual(replayed["result_state"], "CREATED")
        self.assertEqual(replayed["durable_receipt_sha256"], legacy_receipt_sha256)
        self.assertEqual(
            json.loads(receipt_path.read_text(encoding="utf-8"))["receipt_sha256"],
            legacy_receipt_sha256,
        )
        self.assertEqual(
            replayed["lifecycle_integrity"]["source"],
            "checkout_retention_db",
        )
        self.assertFalse(
            replayed["lifecycle_integrity"]["bound_to_durable_receipt"]
        )
        self.assertEqual(
            replayed["lifecycle_integrity"]["sha256"],
            worktree_ensure._sha256_json(replayed["lifecycle"]),
        )

    def test_existing_exact_worktree_is_already_correct(self) -> None:
        first = self._parameters(key="create-first")
        self.assertEqual(self._ensure(first)["result_state"], "CREATED")
        second = self._parameters(key="observe-existing")

        result = self._ensure(second)

        self.assertEqual(result["result_state"], "ALREADY_CORRECT")
        self.assertFalse(result["replayed"])
        self.assertEqual(result["lifecycle"]["terminal_decision"], "retain")
        self.assertFalse(result["lifecycle"]["automatic_cleanup_authorized"])

    def test_protected_existing_checkout_denial_has_no_checkout_effect(self) -> None:
        first = self._parameters(key="retained-first")
        created = self._ensure(first)
        self.assertEqual(created["result_state"], "CREATED")
        second = self._parameters(key="retained-denied", owner="successor-owner")
        target = Path(str(first["target_path"]))

        def snapshot():
            with closing(checkouts._database()) as connection:
                return list(connection.iterdump())

        before = snapshot()
        git_before = self._git(target, "status", "--porcelain=v1", "--branch").stdout
        with patch.object(
            worktree_ensure, "_configure_adler_sidecar_pointer_with_live_lease"
        ) as sidecar:
            result = self._ensure(
                second,
                inspect_lease=lambda key: {**self._lease(key), "owner_id": "successor-owner"},
            )
        sidecar.assert_not_called()
        self.assertEqual(result["result_state"], "CONFLICT")
        self.assertEqual(result["error_class"], "CHECKOUT_IDENTITY_SUPERSESSION_REQUIRED")
        self.assertEqual(result["post_state"]["classification"], "ALREADY_CORRECT")
        self.assertFalse(result.get("mutation"))
        self.assertEqual(snapshot(), before)
        self.assertEqual(self._git(target, "status", "--porcelain=v1", "--branch").stdout, git_before)
        self.assertEqual(self._git(target, "rev-parse", "HEAD").stdout.strip(), self.head)
        self.assertEqual(json.loads(Path(result["durable_receipt_path"]).read_text())["state"], "complete")

    def test_other_lifecycle_conflict_is_not_classified_as_no_effect(self) -> None:
        self.assertEqual(self._ensure(self._parameters(key="create-first"))["result_state"], "CREATED")
        with patch.object(
            worktree_ensure, "_bind_checkout_lifecycle",
            side_effect=worktree_ensure.checkout_identity.CheckoutIdentityConflict("ambiguous late conflict"),
        ):
            with self.assertRaisesRegex(worktree_ensure.checkout_identity.CheckoutIdentityConflict, "ambiguous late"):
                self._ensure(self._parameters(key="late-conflict"))

    def test_conflicting_target_fails_closed_and_records_friction(self) -> None:
        target = self.worktree_root / "occupied"
        target.mkdir()
        result = self._ensure(self._parameters(key="conflict", target=target))

        self.assertEqual(result["result_state"], "CONFLICT")
        self.assertEqual(result["error_class"], "WORKTREE_CONFLICT")
        self.assertEqual(len(self.friction_events), 1)
        self.assertEqual(self.friction_events[0]["kind"], "fail_closed_gate")

    def test_foreign_lease_is_rejected_without_mutation(self) -> None:
        def foreign_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": "foreign-owner",
                "expires_at_unix": int(time.time()) + 3600,
            }

        parameters = self._parameters(key="foreign-lease")
        result = self._ensure(parameters, inspect_lease=foreign_lease)

        self.assertEqual(result["result_state"], "REJECTED_BY_LEASE")
        self.assertEqual(result["error_class"], "LEASE_REJECTED")
        self.assertFalse(Path(parameters["target_path"]).exists())

    def test_missing_lease_rejection_names_the_acquiring_route(self) -> None:
        parameters = self._parameters(key="missing-lease")

        result = self._ensure(parameters, inspect_lease=lambda _key: None)

        self.assertEqual(result["result_state"], "REJECTED_BY_LEASE")
        remediation = result["lease_remediation"]
        self.assertFalse(remediation["satisfied"])
        self.assertEqual(remediation["blocking_statuses"], ["missing"])
        self.assertEqual(
            sorted(remediation["missing_resource_keys"]),
            sorted(
                [
                    f"path:{parameters['target_path']}",
                    f"repo:{parameters['repo']}:branch:{parameters['branch']}",
                ]
            ),
        )
        self.assertEqual(remediation["acquiring_grip"], "work-acquire")
        self.assertTrue(remediation["retry_safe_after_remediation"])
        self.assertIn("work-acquire", remediation["recommended_next_action"])
        self.assertIn("new idempotency_key", remediation["recommended_next_action"])
        self.assertEqual(
            [entry["status"] for entry in result["lease"]["checked"]],
            ["missing", "missing"],
        )

    def test_expired_lease_rejection_recommends_reacquisition_not_renewal(self) -> None:
        def expired_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": self.owner,
                "expires_at_unix": int(time.time()) - 60,
            }

        result = self._ensure(
            self._parameters(key="expired-lease"), inspect_lease=expired_lease
        )

        self.assertEqual(result["result_state"], "REJECTED_BY_LEASE")
        remediation = result["lease_remediation"]
        self.assertEqual(remediation["blocking_statuses"], ["expired"])
        self.assertEqual(remediation["missing_resource_keys"], [])
        self.assertTrue(remediation["retry_safe_after_remediation"])
        action = remediation["recommended_next_action"]
        # renew_resources raises ResourceLeaseExpired once expires_at_unix <= now, so
        # renewal is never a valid route out of the expired state.
        self.assertIn("re-acquired, not renewed", action)
        self.assertIn("grabowski_resource_acquire", action)

    def test_rejection_replays_unchanged_so_remediation_demands_a_new_key(self) -> None:
        live = False

        def toggling_lease(resource_key: str) -> dict[str, object] | None:
            if not live:
                return None
            return {
                "resource_key": resource_key,
                "owner_id": self.owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        rejected = self._ensure(
            self._parameters(key="replay-hazard"), inspect_lease=toggling_lease
        )
        self.assertEqual(rejected["result_state"], "REJECTED_BY_LEASE")

        live = True
        replayed = self._ensure(
            self._parameters(key="replay-hazard"), inspect_lease=toggling_lease
        )

        # The durable rejection is immutable evidence: the same key replays it even
        # though the leases are now satisfied. This is exactly why the remediation
        # prescribes a fresh key rather than an unchanged retry.
        self.assertEqual(replayed["result_state"], "REJECTED_BY_LEASE")
        self.assertTrue(replayed["replayed"])
        self.assertIn(
            "new idempotency_key", replayed["lease_remediation"]["recommended_next_action"]
        )

        fresh = self._ensure(
            self._parameters(key="replay-hazard-2"), inspect_lease=toggling_lease
        )
        self.assertEqual(fresh["result_state"], "CREATED")

    def test_live_foreign_lease_rejection_forbids_unchanged_retry(self) -> None:
        def foreign_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": "foreign-owner",
                "expires_at_unix": int(time.time()) + 3600,
            }

        result = self._ensure(
            self._parameters(key="foreign-remediation"), inspect_lease=foreign_lease
        )

        remediation = result["lease_remediation"]
        self.assertEqual(remediation["blocking_statuses"], ["foreign_owner"])
        self.assertIsNone(remediation["acquiring_grip"])
        self.assertFalse(remediation["retry_safe_after_remediation"])
        self.assertIn("do not retry unchanged", remediation["recommended_next_action"])

    def test_unreadable_lease_store_blocks_retry(self) -> None:
        def unreadable(_resource_key: str) -> dict[str, object]:
            raise RuntimeError("lease store unavailable")

        result = self._ensure(
            self._parameters(key="unreadable-lease"), inspect_lease=unreadable
        )

        remediation = result["lease_remediation"]
        self.assertEqual(remediation["blocking_statuses"], ["unreadable"])
        self.assertFalse(remediation["retry_safe_after_remediation"])
        self.assertIn("do not retry", remediation["recommended_next_action"])

    def test_lease_rejection_friction_note_leads_with_the_remediation(self) -> None:
        self._ensure(self._parameters(key="note-order"), inspect_lease=lambda _key: None)

        self.assertEqual(len(self.friction_events), 1)
        notes = self.friction_events[0]["notes"]
        self.assertTrue(notes[0].startswith("remediation: "))
        self.assertIn("work-acquire", notes[0])
        self.assertTrue(any(note.startswith("missing lease: ") for note in notes[1:]))

    def test_satisfied_lease_precondition_reports_no_remediation(self) -> None:
        result = self._ensure(self._parameters(key="satisfied-lease"))

        self.assertEqual(result["result_state"], "CREATED")
        self.assertTrue(result["lease_remediation"]["satisfied"])
        self.assertEqual(result["lease_remediation"]["blocking_statuses"], [])

    def test_same_idempotency_key_cannot_be_rebound_without_new_git_reads(self) -> None:
        original = self._parameters(key="stable-key")
        self.assertEqual(self._ensure(original)["result_state"], "CREATED")
        changed = self._parameters(key="stable-key", branch="invalid..branch")

        def unexpected_runner(_repo: Path, _argv: list[str]) -> dict[str, object]:
            self.fail("idempotency-key reuse must block before new Git observation")

        result = self._ensure(changed, runner=unexpected_runner)

        self.assertEqual(result["result_state"], "CONFLICT")
        self.assertEqual(result["error_class"], "IDEMPOTENCY_KEY_REUSE")

    def test_replay_recovers_crash_after_git_mutation_and_closes_friction(self) -> None:
        parameters = self._parameters(key="crash-window", target=self.worktree_root / "crash")
        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ), patch.object(
            worktree_ensure,
            "_after_worktree_mutation",
            side_effect=SystemExit("simulated process loss"),
        ):
            with self.assertRaises(SystemExit):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    self._lease,
                    record_friction=self._record_friction,
                    resolve_friction=self._resolve_friction,
                )

        receipt_files = list(self.receipt_root.glob("*.json"))
        self.assertEqual(len(receipt_files), 1)
        self.assertEqual(json.loads(receipt_files[0].read_text())["state"], "intent")

        recovered = self._ensure(parameters)

        self.assertEqual(recovered["result_state"], "CREATED")
        self.assertTrue(recovered["replayed"])
        self.assertTrue(recovered["recovered_after_interruption"])
        self.assertEqual(len(self.friction_events), 1)
        self.assertEqual(len(self.friction_closeouts), 1)
        self.assertEqual(
            self.friction_closeouts[0]["event_id"], self.friction_events[0]["event_id"]
        )

    def test_lease_is_rechecked_immediately_before_mutation(self) -> None:
        parameters = self._parameters(key="lease-race", target=self.worktree_root / "lease-race")
        calls = 0

        def changing_lease(resource_key: str) -> dict[str, object]:
            nonlocal calls
            calls += 1
            first_check = calls <= 2
            return {
                "resource_key": resource_key,
                "owner_id": self.owner if first_check else "foreign-owner",
                "expires_at_unix": int(time.time()) + 3600,
            }

        result = self._ensure(parameters, inspect_lease=changing_lease)

        self.assertEqual(result["result_state"], "REJECTED_BY_LEASE")
        self.assertEqual(result["error_class"], "LEASE_REJECTED_BEFORE_MUTATION")
        self.assertEqual(calls, 4)
        self.assertFalse(Path(parameters["target_path"]).exists())

    def test_replay_finalizes_verified_state_after_lease_expiry_without_mutation(self) -> None:
        parameters = self._parameters(key="crash-expired-lease", target=self.worktree_root / "expired")
        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ), patch.object(
            worktree_ensure,
            "_after_worktree_mutation",
            side_effect=SystemExit("simulated process loss"),
        ):
            with self.assertRaises(SystemExit):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    self._lease,
                    record_friction=self._record_friction,
                    resolve_friction=self._resolve_friction,
                )

        def expired_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": self.owner,
                "expires_at_unix": int(time.time()) - 1,
            }

        def readback_only_runner(repo: Path, argv: list[str]) -> dict[str, object]:
            if argv[:3] == ["worktree", "add", "-b"]:
                self.fail("recovery attempted a second mutation after the exact state already existed")
            return grips._default_command_runner(repo, argv)

        recovered = self._ensure(
            parameters,
            runner=readback_only_runner,
            inspect_lease=expired_lease,
        )

        self.assertEqual(recovered["result_state"], "CREATED")
        self.assertTrue(recovered["replayed"])
        self.assertTrue(recovered["recovered_after_interruption"])
        receipt = json.loads(Path(recovered["durable_receipt_path"]).read_text())
        self.assertTrue(receipt["recovery_without_live_lease"])
        self.assertFalse(receipt["lease"]["valid"])
        self.assertEqual(recovered["lifecycle"]["terminal_decision"], "retain")
        self.assertGreater(recovered["lifecycle"]["expires_at_unix"], int(time.time()))

    def _removed_verified_creation(self):
        target = self.worktree_root / "removed-verified"
        parameters = self._parameters(key="removed-proof", branch="topic-removed-proof", target=target)
        with patch.object(
            worktree_ensure, "_bind_checkout_lifecycle",
            side_effect=checkouts.resources.ResourceSchemaInventoryChanged("fixture post-create"),
        ):
            with self.assertRaises(checkouts.resources.ResourceSchemaInventoryChanged):
                self._ensure(parameters)
        path = next(self.receipt_root.glob("*.json"))
        before = json.loads(path.read_text())
        self._git(self.repo, "worktree", "remove", str(target))
        self._git(self.repo, "branch", "-D", "topic-removed-proof")
        return parameters, path, before

    def _assert_absent_reservation(self, before, *, released):
        binding = before["verified_post_create"]["reserved_lifecycle"]
        with closing(checkouts._database()) as db:
            identity = db.execute(
                "SELECT state FROM checkout_identity_reservations WHERE intent_key=?",
                (binding["identity_reservation"]["intent_key"],),
            ).fetchone()
            lifecycle = db.execute(
                "SELECT phase FROM lifecycle_bindings WHERE checkout_key=?",
                (binding["checkout_key"],),
            ).fetchone()
        self.assertEqual(identity[0], "aborted" if released else "reserved")
        if released:
            self.assertIsNone(lifecycle)
        else:
            self.assertEqual(lifecycle[0], "active")

    def test_absent_verified_creation_releases_exact_initial_reservation(self):
        parameters, path, before = self._removed_verified_creation()
        def no_create(repo, argv):
            self.assertNotEqual(argv[:2], ["worktree", "add"])
            return grips._default_command_runner(repo, argv)
        with patch.dict(os.environ, {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)}):
            result = worktree_ensure.ensure_worktree(
                parameters, no_create, self._lease, recover_existing_only=True,
            )
        self.assertEqual(result["error_class"], "VERIFIED_CREATE_ABSENT")
        self.assertEqual(result["result_state"], "CONFLICT")
        self.assertTrue(result["lifecycle_reservation"]["released"])
        self.assertEqual(json.loads(path.read_text())["verified_post_create"], before["verified_post_create"])
        self._assert_absent_reservation(before, released=True)
        self.assertEqual(self._ensure(parameters, runner=no_create)["durable_receipt_sha256"],
                         result["durable_receipt_sha256"])

    def test_absent_verified_creation_replays_after_abort_before_receipt(self):
        parameters, path, before = self._removed_verified_creation()
        original_write = worktree_ensure._write_receipt
        def lose_receipt(receipt_path, record):
            if record.get("error_class") == "VERIFIED_CREATE_ABSENT":
                raise SystemExit("fixture crash after committed abort")
            return original_write(receipt_path, record)
        with patch.object(worktree_ensure, "_write_receipt", side_effect=lose_receipt):
            with self.assertRaises(SystemExit):
                self._ensure(parameters)
        self.assertEqual(json.loads(path.read_text())["receipt_sha256"], before["receipt_sha256"])
        self._assert_absent_reservation(before, released=True)
        result = self._ensure(parameters)
        self.assertEqual(result["error_class"], "VERIFIED_CREATE_ABSENT")
        self._assert_absent_reservation(before, released=True)

    def test_absent_verified_creation_does_not_release_drifted_binding(self):
        parameters, path, before = self._removed_verified_creation()
        binding = before["verified_post_create"]["reserved_lifecycle"]
        with closing(checkouts._database()) as db, db:
            db.execute("UPDATE lifecycle_bindings SET purpose=? WHERE checkout_key=?",
                       ("changed fixture", binding["checkout_key"]))
        with self.assertRaisesRegex(RuntimeError, "reservation changed"):
            self._ensure(parameters)
        self.assertEqual(json.loads(path.read_text())["receipt_sha256"], before["receipt_sha256"])
        self._assert_absent_reservation(before, released=False)
        self.assertEqual(checkouts._strict_lifecycle_binding(binding["checkout_key"])["purpose"], "changed fixture")

    def test_absent_verified_creation_requires_live_lease(self):
        parameters, path, before = self._removed_verified_creation()
        with self.assertRaises(worktree_ensure.WorktreeEnsureAction):
            self._ensure(parameters, inspect_lease=lambda key: None)
        self.assertEqual(json.loads(path.read_text())["receipt_sha256"], before["receipt_sha256"])
        self._assert_absent_reservation(before, released=False)

    def test_replay_detects_post_state_drift(self) -> None:
        parameters = self._parameters(key="drift")
        created = self._ensure(parameters)
        self.assertEqual(created["result_state"], "CREATED")
        (Path(parameters["target_path"]) / "drift.txt").write_text("changed\n", encoding="utf-8")

        replayed = self._ensure(parameters)

        self.assertEqual(replayed["result_state"], "CONFLICT")
        self.assertEqual(replayed["error_class"], "POST_STATE_DRIFT")
        self.assertTrue(replayed["replayed"])

    def test_schema_foreign_but_integrity_valid_receipt_is_rejected(self) -> None:
        parameters = self._parameters(key="foreign-schema")
        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ):
            self.receipt_root.mkdir(mode=0o700)
            receipt_path, _lock_path = worktree_ensure._receipt_paths(parameters["idempotency_key"])
            worktree_ensure._write_receipt(
                receipt_path,
                {
                    "kind": "foreign.receipt",
                    "schema_version": 1,
                    "state": "complete",
                    "result_state": "CREATED",
                    "parameters_sha256": "a" * 64,
                    "idempotency_key_sha256": "b" * 64,
                    "inputs": {},
                    "post_state": {},
                    "lease": {},
                    "error_class": None,
                    "error": "",
                    "friction": None,
                    "friction_closeout": None,
                    "created_at_unix": 1,
                    "updated_at_unix": 1,
                },
            )

        with self.assertRaises(worktree_ensure.WorktreeEnsureAction):
            self._ensure(parameters)
        self.assertFalse(Path(parameters["target_path"]).exists())

    def test_receipt_rejects_lifecycle_cleanup_authority(self) -> None:
        parameters = self._parameters(key="unsafe-lifecycle")
        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ):
            self.receipt_root.mkdir(mode=0o700)
            receipt_path, _lock_path = worktree_ensure._receipt_paths(
                parameters["idempotency_key"]
            )
            inputs = worktree_ensure._normalize_inputs(parameters)
            worktree_ensure._write_receipt(
                receipt_path,
                {
                    "kind": worktree_ensure.RECEIPT_KIND,
                    "schema_version": 1,
                    "state": "complete",
                    "result_state": "CREATED",
                    "parameters_sha256": worktree_ensure._sha256_json(inputs),
                    "idempotency_key_sha256": "b" * 64,
                    "inputs": {k: v for k, v in inputs.items() if k != "idempotency_key"},
                    "post_state": {},
                    "lease": {},
                    "lifecycle": {
                        "automatic_cleanup_authorized": True,
                        "terminal_decision": "retain",
                    },
                    "error_class": None,
                    "error": "",
                    "friction": None,
                    "friction_closeout": None,
                    "created_at_unix": 1,
                    "updated_at_unix": 1,
                },
            )

        with self.assertRaisesRegex(
            worktree_ensure.WorktreeEnsureAction,
            "cleanup authority",
        ):
            self._ensure(parameters)

    def test_receipt_lock_symlink_is_rejected_without_touching_target(self) -> None:
        parameters = self._parameters(key="symlink-lock")
        victim = self.root / "victim.txt"
        victim.write_text("unchanged\n", encoding="utf-8")
        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ):
            self.receipt_root.mkdir(mode=0o700)
            _receipt_path, lock_path = worktree_ensure._receipt_paths(parameters["idempotency_key"])
            lock_path.symlink_to(victim)
            with self.assertRaises(worktree_ensure.WorktreeEnsureAction):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    self._lease,
                )

        self.assertEqual(victim.read_text(encoding="utf-8"), "unchanged\n")
        self.assertFalse(Path(parameters["target_path"]).exists())

    def test_known_git_rejection_returns_not_accepted(self) -> None:
        parameters = self._parameters(key="rejected", target=self.worktree_root / "rejected")

        def rejecting_runner(repo: Path, argv: list[str]) -> dict[str, object]:
            if argv[:3] == ["worktree", "add", "-b"]:
                return {"returncode": 128, "stdout": "", "stderr": "simulated rejection"}
            return grips._default_command_runner(repo, argv)

        result = self._ensure(parameters, runner=rejecting_runner)

        self.assertEqual(result["result_state"], "NOT_ACCEPTED")
        self.assertEqual(result["error_class"], "GIT_WORKTREE_ADD_REJECTED")
        self.assertFalse(Path(parameters["target_path"]).exists())
        common_dir = checkouts._git_common_dir(self.repo)
        checkout_key = checkouts._checkout_key(
            common_dir, Path(str(parameters["target_path"]))
        )
        self.assertEqual(checkouts._lifecycle_bindings([checkout_key]), {})
        self.assertEqual(len(self.friction_events), 1)

    def test_partial_conflict_preserves_lifecycle_binding(self) -> None:
        parameters = self._parameters(
            key="partial-conflict",
            branch="feat/partial-conflict",
            target=self.worktree_root / "partial-conflict",
        )

        def dirtying_runner(repo: Path, argv: list[str]) -> dict[str, object]:
            result = grips._default_command_runner(repo, argv)
            if argv[:3] == ["worktree", "add", "-b"] and result["returncode"] == 0:
                target = Path(str(parameters["target_path"]))
                (target / "untracked.txt").write_text("partial\n", encoding="utf-8")
            return result

        result = self._ensure(parameters, runner=dirtying_runner)

        self.assertEqual(result["result_state"], "CONFLICT")
        self.assertEqual(result["error_class"], "POST_MUTATION_CONFLICT")
        self.assertTrue(Path(str(parameters["target_path"])).is_dir())
        reservation = result["lifecycle_reservation"]
        self.assertTrue(reservation["preserved"])
        self.assertFalse(reservation["released"])
        binding = reservation["binding"]
        self.assertEqual(binding["phase"], "active")
        self.assertEqual(binding["source"]["id"], "STORAGE-LIFECYCLE-V1-T003")
        self.assertIn(
            binding["checkout_key"],
            checkouts._lifecycle_bindings([binding["checkout_key"]]),
        )

    def test_surface_dispatches_successful_worktree_ensure_receipt(self) -> None:
        parameters = self._parameters(key="surface-success")
        output = {
            "receipt_status": "passed",
            "result_state": "CREATED",
            "durable_receipt_path": str(self.receipt_root / "surface.json"),
            "durable_receipt_sha256": "a" * 64,
            "post_state": {"matches_requested_state": True},
        }
        friction_module = types.ModuleType("grabowski_friction")
        friction_module.record_friction_event = lambda **_kwargs: {}
        friction_module.resolve_friction = lambda **_kwargs: {}
        resources_module = types.ModuleType("grabowski_resources")
        resources_module.inspect_resource = lambda _resource_key: {}
        with patch.dict(
            sys.modules,
            {
                "grabowski_friction": friction_module,
                "grabowski_resources": resources_module,
            },
        ), patch.object(worktree_ensure, "ensure_worktree", return_value=output) as ensure_mock:
            result = grips.grip_run(
                "worktree-ensure",
                parameters,
                profile="operator",
                allow_mutation=True,
            )

        self.assertEqual(result["receipt"]["status"], "passed")
        self.assertEqual(result["output"]["result_state"], "CREATED")
        self.assertEqual(ensure_mock.call_count, 1)
        check_ids = {item["id"] for item in result["receipt"]["checks"]}
        self.assertIn("worktree_ensure_result", check_ids)
        self.assertIn("durable_receipt", check_ids)

    def test_surface_requires_mutation_permission(self) -> None:
        result = grips.grip_run(
            "worktree-ensure",
            self._parameters(key="permission"),
            profile="operator",
            allow_mutation=False,
        )

        self.assertEqual(result["receipt"]["status"], "blocked")
        self.assertEqual(result["output"]["blocked_reasons"], ["mutation_permission_missing"])
        contract = next(
            item for item in grips.grip_list("operator")["grips"]
            if item["name"] == "worktree-ensure"
        )
        self.assertTrue(contract["availability"]["available"])
        self.assertTrue(contract["availability"]["requires_allow_mutation"])


    def test_system_convergence_context_reaches_work_admission_with_lane_plan_binding(self) -> None:
        parameters = self._parameters(
            key="system-convergence-bound",
            branch="feat/system-convergence-bound",
            target=self.worktree_root / "system-convergence-bound",
        )
        context = {
            "change_risk": "R2",
            "target_criticality": "essential",
            "expected_protocol_head": "d" * 40,
        }
        plan_sha256 = "f" * 64
        parameters["system_convergence"] = context
        parameters["system_convergence_plan_sha256"] = plan_sha256
        calls: list[dict[str, object]] = []

        def assessor(**kwargs: object) -> dict[str, object]:
            calls.append(dict(kwargs))
            return {
                "schema_version": 1,
                "kind": "grabowski.repository_work_admission",
                "repository": str(self.repo.resolve()),
                "operation": "worktree_create",
                "decision": "allow",
                "blocker_codes": [],
                "blockers": [],
                "read_only": True,
                "system_convergence_plan": {"plan_sha256": plan_sha256},
                "assessment_sha256": "a" * 64,
            }

        result = self._ensure(parameters, assess_admission=assessor)

        self.assertEqual(result["result_state"], "CREATED")
        self.assertEqual(calls[0]["system_convergence"], context)
        self.assertEqual(
            result["work_admission"]["system_convergence_plan"]["plan_sha256"],
            plan_sha256,
        )
        receipt = json.loads(Path(result["durable_receipt_path"]).read_text())
        self.assertEqual(receipt["inputs"]["system_convergence"], context)
        self.assertEqual(
            receipt["inputs"]["system_convergence_plan_sha256"], plan_sha256
        )

    def test_system_convergence_plan_hash_mismatch_blocks_before_git_mutation(self) -> None:
        parameters = self._parameters(
            key="system-convergence-mismatch",
            branch="feat/system-convergence-mismatch",
            target=self.worktree_root / "system-convergence-mismatch",
        )
        parameters["system_convergence"] = {
            "change_risk": "R2",
            "target_criticality": "essential",
            "expected_protocol_head": "d" * 40,
        }
        parameters["system_convergence_plan_sha256"] = "f" * 64

        def assessor(**_kwargs: object) -> dict[str, object]:
            return {
                "decision": "allow",
                "system_convergence_plan": {"plan_sha256": "e" * 64},
            }

        with self.assertRaisesRegex(
            worktree_ensure.WorktreeEnsurePreflight,
            "plan binding mismatch",
        ):
            self._ensure(parameters, assess_admission=assessor)
        self.assertFalse(Path(str(parameters["target_path"])).exists())
        self.assertEqual(list(self.receipt_root.glob("*.json")), [])

    def test_admission_block_creates_no_checkout_or_lifecycle_state(self) -> None:
        parameters = self._parameters(key="admission-blocked")
        target = Path(str(parameters["target_path"]))
        assessment = {
            "schema_version": 1,
            "decision": "converge_first",
            "blocker_codes": ["worktree-convergence-required"],
            "assessment_sha256": "c" * 64,
            "read_only": True,
        }

        def assessor(**_kwargs: object) -> dict[str, object]:
            raise worktree_ensure.work_admission.WorkAdmissionBlocked(assessment)

        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ):
            result = worktree_ensure.ensure_worktree(
                parameters,
                grips._default_command_runner,
                self._lease,
                record_friction=self._record_friction,
                resolve_friction=self._resolve_friction,
                assess_admission=assessor,
            )

        self.assertEqual(result["result_state"], "NOT_ACCEPTED")
        self.assertEqual(result["error_class"], "WORK_ADMISSION_BLOCKED")
        self.assertEqual(result["work_admission"], assessment)
        self.assertFalse(target.exists())
        self.assertEqual(checkouts._lifecycle_bindings([]), {})
        self.assertEqual(len(self.friction_events), 1)

    def test_non_direct_work_lane_source_still_gets_adler_pointer(self) -> None:
        lane_id = "7" * 32
        worktree = self.worktree_root / "obligation-adler-sidecar"
        worktree.mkdir()
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "operator_obligation",
            "source_id": "operator-obligation-adler-test",
            "target_path": str(worktree),
        }
        state_root = self.root / "obligation-adler-state"

        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(state_root)}):
            result = worktree_ensure._configure_adler_sidecar_pointer(inputs)

        expected = state_root.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        self.assertEqual(result["state"], "configured")
        self.assertEqual(os.readlink(worktree / ".adler" / "inbox.json"), str(expected))

    def test_legacy_same_lane_pointer_is_not_retargeted(self) -> None:
        lane_id = "6" * 32
        worktree = self.worktree_root / "legacy-existing"
        worktree.mkdir()
        state = self.root / "legacy-state"
        pointer = worktree / ".adler" / "inbox.json"
        pointer.parent.mkdir(mode=0o700)
        (pointer.parent / ".gitignore").write_bytes(b"*\n")
        (pointer.parent / ".gitignore").chmod(0o600)
        legacy = state / "worktree-inboxes" / f"{lane_id}.json"
        pointer.symlink_to(legacy)
        inputs = {"lease_owner_id": f"lane:{lane_id}", "source_kind": "work_lane",
                  "source_id": lane_id, "target_path": str(worktree)}
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(state)}):
            result = worktree_ensure._configure_adler_sidecar_pointer(inputs)
        self.assertEqual(result["state"], "configured")
        self.assertEqual(os.readlink(pointer), str(legacy))
        self.assertFalse((legacy.parent / f"{lane_id}.advice").exists())

    def test_work_lane_checkout_gets_minimal_adler_pointer_without_inbox_write(self) -> None:
        lane_id = "a" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(
            key="adler-sidecar-pointer",
            branch="feat/adler-sidecar-pointer",
            target=self.worktree_root / "adler-sidecar-pointer",
            owner=owner,
        )
        parameters["source_kind"] = "work_lane"
        parameters["source_id"] = lane_id
        state_root = self.root / "adler-state"
        def lane_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(state_root)}):
            created = self._ensure(parameters, inspect_lease=lane_lease)
        self.assertEqual(created["result_state"], "CREATED")
        sidecar = Path(str(parameters["target_path"])) / ".adler"
        expected = state_root / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        self.assertEqual(created["adler_sidecar"]["state"], "configured")
        self.assertEqual(os.readlink(sidecar / "inbox.json"), str(expected))
        self.assertEqual((sidecar / ".gitignore").read_bytes(), b"*\n")
        self.assertFalse(expected.exists())
        self.assertEqual(
            self._git(Path(str(parameters["target_path"])), "status", "--porcelain=v1").stdout,
            "",
        )

    @contextmanager
    def native_same_checkout_fixture(
        self, *, advance=False, archived=False, variant="", source_kind="direct",
        remote_only=False, descendant_at_closeout=False, writer_status=None,
    ):
        import grabowski_work_acquire as acquire

        suffix = f"-{variant}" if variant else ""
        params = {
            "source_kind": source_kind,
            "source_id": "test/repo#41" if source_kind == "github_issue" else "test:handoff",
            "controller_actor": "test:controller", "repo": str(self.repo),
            "base_head": self.head, "branch": "feat/native-handoff" + suffix,
            "target_path": str(self.worktree_root / ("native" + suffix)),
            "purpose": "native handoff integration fixture",
            "artifact_class": "implementation-worktree",
            "retention_until_unix": self.retention_until,
            "idempotency_key": "native-original" + suffix, "ttl_seconds": 3600,
        }
        original_runner = grips._default_command_runner
        remote_head = self.head

        def git_read(repo, argv, **kwargs):
            if argv[0] == "ls-remote":
                return {"returncode": 0, "stdout": f"{remote_head}\trefs/heads/{params['branch']}\n"}
            return original_runner(repo, argv, **kwargs)

        def pr_read(repo, *, pr_number, branch, head, required_state, require_ready_same_repo=False):
            self.assertEqual(42, pr_number)
            self.assertEqual(params["branch"], branch)
            self.assertEqual(remote_head, head)
            self.assertEqual("OPEN", required_state)
            self.assertTrue(require_ready_same_repo)
            return {"repository": "test/repo", "pr_number": pr_number, "state": "OPEN",
                    "head_ref_name": branch, "head_sha": head}

        def ensure(parameters, runner, inspect_resource, **kwargs):
            return worktree_ensure.ensure_worktree(
                parameters, runner, inspect_resource,
                assess_admission=lambda **kw: {
                    "decision": "execute",
                    "system_convergence_plan": worktree_ensure.work_admission.plan_system_convergence(
                        parameters["system_convergence"]
                    ),
                },
                record_friction=self._record_friction, resolve_friction=self._resolve_friction,
                **kwargs,
            )

        with patch.dict(os.environ, {
            "GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes"),
            "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
            "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler-native"),
        }), patch.object(acquire, "_git_runner", side_effect=git_read), patch.object(
            acquire, "_github_pr_exact_head", side_effect=pr_read,
        ) as publication:
            def invoke(parameters, ensure_fn=ensure):
                return acquire.acquire_work(
                    parameters, ensure_worktree_fn=ensure_fn,
                    runner=original_runner,
                )
            if writer_status is None:
                first = invoke(params)
            else:
                def start(argv, *, cwd, runtime_seconds):
                    job = {
                        "unit": "grabowski-job-123456abcdef", "job_id": "123456abcdef",
                        "owner": "uid:1000", "cwd": cwd, "runtime_seconds": runtime_seconds,
                        "argv_sha256": acquire._sha(argv), "metadata_path": str(self.root / "job"),
                    }
                    writer_status["metadata"] = job
                    writer_status["unit"] = job["unit"]
                    return job

                first = acquire.acquire_work(
                    {**params, "scoped_writer_actor": "test:writer", "scoped_writer_argv": ["true"]},
                    ensure_worktree_fn=ensure, runner=original_runner, start_writer_fn=start,
                )
            self.assertEqual("ready", first["state"], first)
            target = Path(params["target_path"])
            self.assertEqual("configured", first["worktree_receipt"]["adler_sidecar"]["state"])
            # Normal progress means the original identity generation's HEAD
            # is older than the terminal PR head.
            (target / "README.md").write_text("published change\n")
            self._git(target, "add", "README.md")
            self._git(target, "commit", "-m", "published change")
            remote_head = self._git(target, "rev-parse", "HEAD").stdout.strip()
            if descendant_at_closeout:
                terminal_head = remote_head
                # The provider has advanced the same PR before native closeout.
                # Keep the actual local predecessor and the real descendant object.
                (target / "README.md").write_text("published before closeout\n")
                self._git(target, "add", "README.md")
                self._git(target, "commit", "-m", "published before closeout")
                remote_head = self._git(target, "rev-parse", "HEAD").stdout.strip()
                self._git(target, "reset", "--hard", terminal_head)
            closed = acquire._persist_terminal_closeout_impl(
                first["lane_id"], None, expected_receipt_sha256=None,
                _published_pr={"expected_inputs": first["inputs"], "pr_number": 42, "pr_origin": "opened"},
            )
            self.assertEqual("pr_opened", closed["terminal_closeout"]["closeout_state"])
            self.assertFalse(acquire._terminal_lane_resource_observation(closed)[2])
            if advance:
                if descendant_at_closeout:
                    self._git(target, "reset", "--hard", remote_head)
                (target / "README.md").write_text("published follow-up after closeout\n")
                self._git(target, "add", "README.md")
                # Cases share an object store and may unlink the tip within one Git timestamp second.
                self._git(target, "commit", "-m", "published follow-up after closeout" + suffix)
                remote_head = self._git(target, "rev-parse", "HEAD").stdout.strip()
                if remote_only:
                    # Synthetic Git fixture: provider has the descendant object,
                    # while the retained local checkout stays at its published head.
                    self._git(target, "reset", "--hard", closed["terminal_closeout"]["published_pr"]["head_sha"])
            if archived:
                with patch.object(checkouts.operator, "_require_operator_mutation"), patch.object(
                    checkouts.base, "_append_audit",
                ):
                    checkouts.grabowski_checkout_archive(
                        repo=str(self.repo), checkout_path=str(target),
                        owner_id=first["inputs"]["lease_owner_id"],
                        purpose="preserve the exact published descendant",
                        retention_until_unix=self.retention_until,
                        expected_head=remote_head, expected_branch=params["branch"],
                    )
            successor = {**params, "source_kind": "work_lane", "source_id": first["lane_id"],
                         "base_head": remote_head, "idempotency_key": "native-successor" + suffix}
            yield acquire, params, closed, successor, invoke, ensure, publication

    def test_native_issue_handoff_preserves_historical_source(self) -> None:
        with self.native_same_checkout_fixture(
            variant="issue-source", source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            receipt = acquire._state_root() / f"{prior['lane_id']}.json"
            before = receipt.read_bytes()
            source = {"kind": "github_issue", "id": "test/repo#41"}
            self.assertEqual(source, prior["lifecycle_source"])
            self.assertEqual(source, prior["worktree_receipt"]["lifecycle"]["source"])
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual(before, receipt.read_bytes())
            self.assertEqual(
                {"kind": "work_lane", "id": result["lane_id"]},
                result["lifecycle_source"],
            )
            handoff = result["checkout_handoff"]
            self.assertEqual(prior["receipt_sha256"], handoff["predecessor_receipt_sha256"])
            self.assertEqual("github_issue", handoff["retained_identity"]["source_kind"])
            self.assertEqual("test/repo#41", handoff["retained_identity"]["source_id"])
            self.assertEqual(42, handoff["publication"]["pr_number"])
            self.assertEqual(successor["base_head"], self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
            self.assertFalse(acquire._terminal_lane_resource_observation(prior)[2])
            self.assertEqual("ready", invoke(successor)["state"])

    def test_native_issue_handoff_requires_bound_publication(self) -> None:
        with self.native_same_checkout_fixture(
            variant="issue-unbound", source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            receipt = acquire._state_root() / f"{prior['lane_id']}.json"
            old = acquire._read_state(receipt)
            old["terminal_closeout"].pop("published_pr")
            acquire._write_state(receipt, old)
            before = receipt.read_bytes()
            result = invoke(successor)
            self.assertEqual("blocked", result["state"], result)
            self.assertEqual("CHECKOUT_HANDOFF_DENIED", result["error_class"])
            self.assertFalse(result["effect_observed"])
            self.assertEqual(before, receipt.read_bytes())
            self.assertFalse(acquire._terminal_lane_resource_observation(result)[2])

    def test_native_handoff_adopts_exact_published_descendant(self) -> None:
        for archived in (False, True):
            with self.subTest(archived=archived), self.native_same_checkout_fixture(
                advance=True, archived=archived, variant=f"archived-{archived}",
            ) as (acquire, params, prior, successor, invoke, ensure, publication):
                target = Path(params["target_path"])
                previous = prior["terminal_closeout"]["published_pr"]["head_sha"]
                head = successor["base_head"]
                self.assertNotEqual(previous, head)
                receipt_path = acquire._state_root() / f"{prior['lane_id']}.json"
                historical = receipt_path.read_bytes()
                archive_before = checkouts._latest_archive_for_key(
                    prior["worktree_receipt"]["lifecycle"]["checkout_key"]
                )
                result = invoke(successor)
                self.assertEqual("ready", result["state"], result)
                self.assertEqual(head, result["checkout_handoff"]["publication"]["head_sha"])
                self.assertEqual(historical, receipt_path.read_bytes())
                self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
                self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
                self.assertEqual("ready", invoke(successor)["state"])
                self.assertEqual(
                    f"lane:{result['lane_id']}",
                    result["worktree_receipt"]["lifecycle"]["owner_id"],
                )
                if archived:
                    self.assertIsNotNone(archive_before)
                    self.assertEqual(
                        archive_before["archive_id"], result["checkout_handoff"]["archive_id"],
                    )
                    self.assertTrue(all(
                        row["present"] for row in checkouts._verify_recovery_refs(
                            self.repo, archive_before["recovery_refs"],
                        )
                    ))
                    self.assertEqual(
                        archive_before, checkouts._load_archive(archive_before["archive_id"]),
                    )

    def test_native_handoff_advances_stale_published_checkout(self) -> None:
        with self.native_same_checkout_fixture(
            advance=True, remote_only=True, variant="remote-only", source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            previous = prior["terminal_closeout"]["published_pr"]["head_sha"]
            head = successor["base_head"]
            old_receipt = acquire._state_root() / f"{prior['lane_id']}.json"
            historical = old_receipt.read_bytes()
            self.assertNotEqual(previous, head)
            self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result.get("error"))
            self.assertEqual(head, result["checkout_handoff"]["publication"]["head_sha"])
            self.assertEqual(previous, result["checkout_handoff"]["advance_from_head"])
            self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual("published follow-up after closeout\n", (target / "README.md").read_text())
            self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
            self.assertEqual(historical, old_receipt.read_bytes())
            self.assertEqual(f"lane:{result['lane_id']}", result["worktree_receipt"]["lifecycle"]["owner_id"])
            self.assertFalse(acquire._terminal_lane_resource_observation(prior)[2])
            self.assertEqual("ready", invoke(successor)["state"])

    def test_scoped_job_published_handoff(self) -> None:
        import grabowski_work_acquire as acquire

        status = {
            "systemd_visible": False, "final_status": "succeeded",
            "terminalization_evidence": {
                "source": "persisted-runner-receipt", "query_valid": True, "receipt_valid": True,
                "receipt_sha256": "a" * 64, "payload_sha256": "b" * 64,
                "systemd_visible": False, "final_status": "succeeded",
            },
            "finalization_receipt": {
                "valid": True, "final_status": "succeeded",
                "receipt_sha256": "a" * 64, "payload_sha256": "b" * 64,
            },
        }
        with patch.object(acquire, "_read_scoped_writer_status", return_value=status), self.native_same_checkout_fixture(
            source_kind="direct-user", descendant_at_closeout=True, writer_status=status,
        ) as (_, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            self.assertFalse(acquire._direct_controller_record(prior))
            before = (acquire._state_root() / f"{prior['lane_id']}.json").read_bytes()
            terminal = prior["terminal_closeout"]["published_pr"]["head_sha"]
            now = self.retention_until + 60
            successor["retention_until_unix"] = now + 86400
            with patch.object(time, "time", return_value=now):
                with patch.dict(status["metadata"], job_id="abcdef123456"):
                    denied = invoke(successor)
                    self.assertNotEqual("ready", denied["state"])
                    self.assertEqual(terminal, self._git(target, "rev-parse", "HEAD").stdout.strip())
                result = invoke(successor)
                self.assertEqual("ready", result["state"], result.get("error"))
                self.assertEqual(terminal, result["checkout_handoff"]["advance_from_head"])
                self.assertEqual(successor["base_head"], self._git(target, "rev-parse", "HEAD").stdout.strip())
                self.assertEqual("ready", invoke(successor)["state"])
                self.assertEqual(before, (acquire._state_root() / f"{prior['lane_id']}.json").read_bytes())

    def test_scoped_job_closeout_requires_fresh_success(self) -> None:
        import grabowski_work_acquire as acquire

        for state, visible in (("running", True), ("failed", True), ("succeeded", False)):
            status = {
                "systemd_visible": visible, "final_status": state,
                "terminalization_evidence": {"systemd_visible": visible, "final_status": state},
            }
            with self.subTest(state=state), patch.object(
                acquire, "_read_scoped_writer_status", return_value=status,
            ), self.assertRaisesRegex(RuntimeError, "scoped writer success is unproven"):
                with self.native_same_checkout_fixture(
                    variant=state, source_kind="direct-user", writer_status=status,
                ):
                    self.fail("unproven job closed")

    def test_native_handoff_advances_native_descendant_closeout(self) -> None:
        for further in (False, True):
            with self.subTest(further=further), self.native_same_checkout_fixture(
                descendant_at_closeout=True, advance=further, remote_only=True,
                variant=f"descendant-closeout-{further}", source_kind="github_issue",
            ) as (acquire, params, prior, successor, invoke, ensure, publication):
                target = Path(params["target_path"])
                bound = prior["terminal_closeout"]["published_pr"]
                terminal = bound["head_sha"]
                historical = bound["published_head_sha"]
                head = successor["base_head"]
                self.assertNotEqual(terminal, historical)
                self.assertEqual(further, historical != head)
                self.assertEqual(terminal, self._git(target, "rev-parse", "HEAD").stdout.strip())
                receipt = acquire._state_root() / f"{prior['lane_id']}.json"
                before = receipt.read_bytes()
                result = invoke(successor)
                self.assertEqual("ready", result["state"], result.get("error"))
                self.assertEqual(terminal, result["checkout_handoff"]["advance_from_head"])
                self.assertEqual(head, result["checkout_handoff"]["publication"]["head_sha"])
                self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
                self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
                self.assertEqual(
                    "published follow-up after closeout\n" if further else "published before closeout\n",
                    (target / "README.md").read_text(),
                )
                self.assertEqual(before, receipt.read_bytes())
                self.assertFalse(acquire._terminal_lane_resource_observation(prior)[2])
                self.assertEqual("ready", invoke(successor)["state"])

    def test_native_handoff_materializes_missing_exact_successor_object(self) -> None:
        for case in ("normal", "drift_before", "reply_lost", "crash", "absent_first", "drift_after", "expired"):
            with self.subTest(case=case), self.native_same_checkout_fixture(
                descendant_at_closeout=True, advance=True, remote_only=True,
                variant=f"missing-object-{case}", source_kind="github_issue",
            ) as (acquire, params, prior, successor, invoke, ensure, publication):
                target = Path(params["target_path"])
                head = successor["base_head"]
                previous = prior["terminal_closeout"]["published_pr"]["head_sha"]
                historical = prior["terminal_closeout"]["published_pr"]["published_head_sha"]
                receipt = acquire._state_root() / f"{prior['lane_id']}.json"
                before = receipt.read_bytes()
                remote = self.root / f"remote-missing-object-{case}.git"
                self._git(self.repo, "init", "--bare", str(remote))
                self._git(self.repo, "push", str(remote), f"{head}:refs/heads/{params['branch']}")
                if case == "drift_before":
                    self._git(remote, "update-ref", f"refs/heads/{params['branch']}", historical)
                # The test provider has the real object, but the original
                # repository has not fetched the published successor yet.
                loose = self.repo / ".git" / "objects" / head[:2] / head[2:]
                self.assertTrue(loose.is_file())
                loose.unlink()
                missing = subprocess.run(
                    ["git", "-C", str(self.repo), "cat-file", "-t", head],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(0, missing.returncode)
                refs_before = self._git(self.repo, "for-each-ref", "--format=%(objectname) %(refname)").stdout
                fetches = []
                lane_id = acquire._normalize(successor)["lane_id"]
                pending_path = acquire._state_root() / f"{lane_id}.json"

                def fixture_transport(repo, argv):
                    # Only transport identity is supplied by the isolated
                    # local fixture. Git really fetches the missing object.
                    if "fetch" in argv:
                        fetches.append(argv)
                        journal = acquire._read_state(pending_path)
                        self.assertEqual("CHECKOUT_OBJECT_IMPORT_PENDING", journal["error_class"])
                        self.assertEqual("outcome_unknown", journal["state"])
                        self.assertIsNone(journal["effect_observed"])
                        self.assertIsNone(journal.get("authority"))
                        self.assertEqual("pending", journal["object_import"]["state"])
                        self.assertEqual(head, journal["object_import"]["target_head"])
                        self.assertEqual(len(fetches), journal["object_import"]["attempt_count"])
                        self.assertEqual(
                            journal["checkout_handoff"]["handoff_sha256"],
                            journal["object_import"]["handoff_sha256"],
                        )
                        self.assertEqual(head, argv[-1])
                        self.assertIn("--no-write-fetch-head", argv)
                        self.assertIn("--refmap=", argv)
                        if case == "absent_first" and len(fetches) == 1:
                            return {"returncode": 1, "timed_out": True, "stdout": "", "stderr": ""}
                    result = subprocess.run(
                        ["git", "-C", str(repo), *argv],
                        capture_output=True, text=True, check=False,
                    )
                    if "fetch" in argv:
                        self.assertEqual(0, result.returncode, result.stderr)
                        self.assertEqual(
                            refs_before,
                            self._git(self.repo, "for-each-ref", "--format=%(objectname) %(refname)").stdout,
                        )
                        self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())
                        self.assertEqual(before, receipt.read_bytes())
                        if len(fetches) == 1:
                            if case == "crash":
                                raise SystemExit("lost fetch reply")
                            if case in {"reply_lost", "expired"}:
                                return {"returncode": 1, "timed_out": True, "stdout": "", "stderr": ""}
                            if case == "drift_after":
                                self._git(remote, "update-ref", f"refs/heads/{params['branch']}", historical)
                    return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

                fixture_git_read = acquire._git_runner

                def actual_remote_read(repo, argv, **kwargs):
                    if argv[0] == "ls-remote":
                        # Observe the real changed branch in both publication
                        # admission and pinned object transport, not just fetch.
                        result = subprocess.run(
                            ["git", "-C", str(repo), "ls-remote", "--exit-code", "--refs",
                             str(remote), f"refs/heads/{params['branch']}"],
                            capture_output=True, text=True, check=False,
                        )
                        return {"returncode": result.returncode, "stdout": result.stdout,
                                "stderr": result.stderr}
                    return fixture_git_read(repo, argv, **kwargs)

                with patch.object(
                    grips, "_validate_remote_materialization_target", return_value=str(remote),
                ), patch.object(grips, "_default_command_runner", side_effect=fixture_transport), patch.object(
                    acquire, "_git_runner", side_effect=actual_remote_read,
                ):
                    if case == "crash":
                        with self.assertRaisesRegex(SystemExit, "lost fetch reply"):
                            invoke(successor)
                        result = acquire._read_state(pending_path)
                    else:
                        result = invoke(successor)
                    if case not in {"normal", "drift_before"}:
                        self.assertEqual("outcome_unknown", result["state"], result)
                        self.assertEqual("CHECKOUT_OBJECT_IMPORT_PENDING", result["error_class"])
                        self.assertIsNone(result["effect_observed"])
                        self.assertIsNone(result.get("compensation"))
                        self.assertTrue(acquire._terminal_lane_resource_observation(result)[2])
                        self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())
                        self.assertEqual(before, receipt.read_bytes())
                        intent = result["checkout_handoff"]
                        if case == "drift_after":
                            denied = invoke(successor)
                            self.assertEqual("outcome_unknown", denied["state"], denied)
                            self.assertEqual("target_present", denied["object_import"]["last_readback"])
                            self.assertEqual(1, len(fetches))
                            self.assertIsNone(denied.get("authority"))
                            self._git(remote, "update-ref", f"refs/heads/{params['branch']}", head)
                        if case == "expired":
                            expiry = max(row["expires_at_unix"] for row in result["lease_receipt"]["leases"])
                            with patch.object(acquire.time, "time", return_value=expiry + 1):
                                result = invoke(successor)
                            self.assertTrue(result["interrupted_ensure_recovery"]["fresh_lease_authority"])
                        else:
                            result = invoke(successor)
                        self.assertEqual(intent, result["checkout_handoff"])
                        self.assertEqual("verified", result["object_import"]["state"])
                        self.assertEqual(
                            "exact_commit_present_and_bound", result["object_import"]["last_readback"],
                        )
                self.assertEqual(before, receipt.read_bytes())
                self.assertFalse(acquire._terminal_lane_resource_observation(prior)[2])
                if case == "drift_before":
                    self.assertEqual("blocked", result["state"], result)
                    self.assertEqual([], fetches)
                    self.assertFalse(result["effect_observed"])
                    self.assertFalse(acquire._terminal_lane_resource_observation(result)[2])
                    self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())
                else:
                    self.assertEqual("ready", result["state"], result.get("error"))
                    self.assertEqual(2 if case == "absent_first" else 1, len(fetches))
                    self.assertEqual("verified", result["object_import"]["state"])
                    self.assertEqual(head, result["checkout_handoff"]["publication"]["head_sha"])
                    self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
                    self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
                    replay = invoke(successor)
                    self.assertEqual("ready", replay["state"])
                    self.assertEqual(result["object_import"], replay["object_import"])

    def test_exact_fresh_base_import_preserves_real_shallow_boundary(self) -> None:
        import grabowski_work_acquire as acquire

        # Use a full provider and actual depth-one clones; only the network
        # identity preflight is replaced with the isolated file transport.
        (self.repo / "README.md").write_text("shallow seed\n", encoding="utf-8")
        self._git(self.repo, "commit", "-am", "shallow seed")
        for case in ("normal", "drift_before", "drift_after", "boundary_changed",
                     "fetch_failed", "successor"):
            with self.subTest(case=case):
                repo = self.root / f"shallow-{case}"
                self._git(self.repo, "clone", "--depth=1", self.repo.as_uri(), str(repo))
                self.assertEqual("true", self._git(repo, "rev-parse", "--is-shallow-repository").stdout.strip())
                shallow = repo / ".git" / "shallow"
                boundary = shallow.read_bytes()
                refs = self._git(repo, "for-each-ref", "--format=%(objectname) %(refname)").stdout
                prior_head = self._git(repo, "rev-parse", "HEAD").stdout.strip()
                fetch_head = repo / ".git" / "FETCH_HEAD"
                fetch_head_before = fetch_head.read_bytes() if fetch_head.exists() else None

                def advance(label):
                    (self.repo / "README.md").write_text(label + "\n", encoding="utf-8")
                    self._git(self.repo, "commit", "-am", label)
                    return self._git(self.repo, "rev-parse", "HEAD").stdout.strip()

                head = advance(f"new protected base {case}")
                self.assertFalse(acquire._exact_import_object_present(repo, head))
                if case == "drift_before":
                    advance("drift before fetch")
                fetched = []
                started = []

                def transport(path, argv, **kwargs):
                    if "fetch" in argv:
                        fetched.append(argv)
                        self.assertIn("--no-update-shallow", argv)
                        self.assertIn("--no-write-fetch-head", argv)
                        self.assertIn("--refmap=", argv)
                        self.assertIn("--no-prune-tags", argv)
                        self.assertEqual(head, argv[-1])
                        self.assertEqual([True], started)
                        if case == "fetch_failed":
                            return {"returncode": 1, "stdout": "", "stderr": "fixture fetch failure"}
                    result = subprocess.run(
                        ["git", "-C", str(path), *argv], capture_output=True, text=True, check=False,
                    )
                    if "fetch" in argv and result.returncode == 0:
                        if case == "boundary_changed":
                            shallow.write_bytes(boundary + head.encode("ascii") + b"\n")
                        if case == "drift_after":
                            advance("drift after fetch")
                    return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

                def invoke():
                    return acquire._materialize_exact_remote_object(
                        {"repo": str(repo), "base_head": head},
                        source_branch="feat/successor" if case == "successor" else "main",
                        before_fetch=lambda: started.append(True),
                    )

                with patch.object(grips, "_validate_remote_materialization_target",
                                  return_value=str(self.repo)), patch.object(
                    grips, "_default_command_runner", side_effect=transport,
                ):
                    if case == "normal":
                        invoke()
                        self.assertTrue(acquire._exact_import_object_present(repo, head))
                        replay = acquire._materialize_exact_remote_object(
                            {"repo": str(repo), "base_head": head}, source_branch="main",
                            before_fetch=lambda: self.fail("present object must not be fetched"),
                            reuse_present=True,
                        )
                        self.assertIsNone(replay)
                    elif case == "successor":
                        with self.assertRaisesRegex(RuntimeError, "non-shallow repository"):
                            invoke()
                    elif case == "drift_before":
                        with self.assertRaises(acquire._ExactRemoteObjectDrift):
                            invoke()
                    elif case == "drift_after":
                        with self.assertRaisesRegex(RuntimeError, "remote head changed"):
                            invoke()
                    elif case == "boundary_changed":
                        with self.assertRaisesRegex(RuntimeError, "shallow boundary changed"):
                            invoke()
                    else:
                        with self.assertRaisesRegex(RuntimeError, "exact object import failed"):
                            invoke()
                self.assertEqual(0 if case in {"successor", "drift_before"} else 1, len(fetched))
                self.assertEqual(refs, self._git(repo, "for-each-ref", "--format=%(objectname) %(refname)").stdout)
                self.assertEqual(prior_head, self._git(repo, "rev-parse", "HEAD").stdout.strip())
                self.assertEqual("", self._git(repo, "status", "--porcelain").stdout)
                self.assertEqual(fetch_head_before, fetch_head.read_bytes() if fetch_head.exists() else None)
                if case != "boundary_changed":
                    self.assertEqual(boundary, shallow.read_bytes())
                if case == "normal":
                    target = self.root / "shallow-materialized"
                    self._git(repo, "worktree", "add", "--detach", str(target), head)
                    self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
                    self.assertEqual("new protected base normal\n", (target / "README.md").read_text())

    def test_direct_pr_import_binds_open_origin_branch_on_shallow_replay(self) -> None:
        import grabowski_work_acquire as acquire

        # A missing PR tip is not the advertised main object. Use real Git,
        # including a lost fetch reply and a changed PR identity on recovery.
        provider = self.repo
        repo = self.root / "pr-clone"
        branch = "claude/pr-update"
        self._git(provider, "commit", "--allow-empty", "-m", "seed")
        self._git(provider, "clone", "--depth=1", provider.as_uri(), str(repo))
        self._git(provider, "checkout", "-b", branch)
        self._git(provider, "commit", "--allow-empty", "-m", "pull request")
        head = self._git(provider, "rev-parse", "HEAD").stdout.strip()
        target = self.worktree_root / "pr-import"
        params = {
            "source_kind": "direct-user", "source_id": "fix-existing-pr",
            "controller_actor": "test:controller", "repo": str(repo),
            "base_head": head, "branch": branch, "target_path": str(target),
            "purpose": "correct an existing pull request",
            "retention_until_unix": self.retention_until,
            "idempotency_key": "fresh-pr-import-767", "ttl_seconds": 3600,
        }
        original = grips._default_command_runner
        actual_run = acquire.operator._run
        row = dict(number=767, headRefName=branch, headRefOid=head,
                   isDraft=False, isCrossRepository=False, baseRefName="main")
        rows = [row]
        fetches = []
        self._git(repo, "remote", "set-url", "origin", "https://github.com/test/repo.git")
        before = (repo / ".git/shallow").read_bytes()
        fetch_head = repo / ".git/FETCH_HEAD"
        initial = fetch_head.read_bytes() if fetch_head.exists() else None

        def observe(command, **kwargs):
            if command[:3] == ["gh", "pr", "list"]:
                self.assertEqual("test/repo", command[command.index("--repo") + 1])
                self.assertEqual(branch, command[command.index("--head") + 1])
                self.assertEqual("open", command[command.index("--state") + 1])
                return {"returncode": 0, "stdout": json.dumps(rows)}
            return actual_run(command, **kwargs)

        def transport(path, argv, **kwargs):
            result = subprocess.run(["git", "-C", str(path), *argv], capture_output=True, text=True)
            if "fetch" in argv:
                self.assertEqual(0, result.returncode, result.stderr)
                fetches.append(argv[-1])
                return {"returncode": 1, "timed_out": True, "stdout": "", "stderr": ""}
            return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

        def ensure(parameters, runner, inspect_resource, **kwargs):
            return worktree_ensure.ensure_worktree(
                parameters, runner, inspect_resource,
                assess_admission=lambda **kw: {
                    "decision": "execute",
                    "system_convergence_plan": worktree_ensure.work_admission.plan_system_convergence(
                        parameters["system_convergence"]
                    ),
                },
                record_friction=self._record_friction, resolve_friction=self._resolve_friction, **kwargs,
            )

        with patch.dict(os.environ, {
            "GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes"),
            "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
            "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler-native"),
        }), patch.object(grips, "_validate_remote_materialization_target", return_value=str(provider)), \
                patch.object(grips, "_default_command_runner", side_effect=transport), \
                patch.object(acquire.operator, "_run", side_effect=observe):
            def invoke():
                return acquire.acquire_work(params, ensure_worktree_fn=ensure, runner=original)

            self.assertFalse(acquire._exact_import_object_present(repo, head))
            rows = [dict(row, isCrossRepository=True)]
            denied = acquire.acquire_work(
                {**params, "idempotency_key": "deny-pr-fork"},
                ensure_worktree_fn=ensure, runner=original,
            )
            self.assertEqual("blocked", denied["state"], denied.get("error"))
            self.assertIn("identity drifted", denied["error"])
            self.assertFalse(fetches)
            self.assertFalse(target.exists())
            rows = [row]
            first = invoke()
            self.assertEqual("outcome_unknown", first["state"], first.get("error"))
            self.assertEqual(767, first["object_import"]["pr_number"])
            self.assertEqual(branch, first["object_import"]["source_branch"])
            self.assertFalse(target.exists())
            self.assertEqual([head], fetches)
            for invalid in ([], [row, row], [dict(row, isDraft=True)], [dict(row, number=768)],
                            [dict(row, headRefName="other")], [dict(row, headRefOid=self.head)],
                            [dict(row, isCrossRepository=True)]):
                rows = invalid
                self.assertEqual("outcome_unknown", invoke()["state"])
                self.assertFalse(target.exists())
            rows = [row]
            restored = invoke()
            self.assertEqual("ready", restored["state"], restored.get("error"))
            self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual([head], fetches)
            self.assertEqual(before, (repo / ".git/shallow").read_bytes())
            self.assertEqual(initial, fetch_head.read_bytes() if fetch_head.exists() else None)

    def test_native_shallow_pending_replay_requires_original_boundary(self) -> None:
        import grabowski_work_acquire as acquire

        provider = self.repo
        repo = self.root / "shallow-replay-repo"
        self._git(provider, "commit", "--allow-empty", "-m", "shallow seed")
        self._git(provider, "clone", "--depth=1", provider.as_uri(), str(repo))
        boundary_path = repo / ".git" / "shallow"
        boundary = boundary_path.read_bytes()
        (provider / "README.md").write_text("protected next head\n")
        self._git(provider, "commit", "-am", "protected next head")
        head = self._git(provider, "rev-parse", "HEAD").stdout.strip()
        target = self.worktree_root / "shallow-replay"
        params = {
            "source_kind": "github_issue", "source_id": "test/repo#41",
            "controller_actor": "test:controller", "repo": str(repo),
            "base_head": head, "branch": "feat/shallow-replay",
            "target_path": str(target), "purpose": "shallow native replay fixture",
            "artifact_class": "implementation-worktree",
            "retention_until_unix": self.retention_until,
            "idempotency_key": "fresh-shallow-replay-boundary", "ttl_seconds": 3600,
        }
        original_runner = grips._default_command_runner
        fetches = []

        def fixture_transport(path, argv, **kwargs):
            result = subprocess.run(
                ["git", "-C", str(path), *argv], capture_output=True, text=True, check=False,
            )
            if "fetch" in argv:
                self.assertEqual(0, result.returncode, result.stderr)
                fetches.append(argv)
                boundary_path.write_bytes(boundary + head.encode("ascii") + b"\n")
            return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

        def ensure(parameters, runner, inspect_resource, **kwargs):
            return worktree_ensure.ensure_worktree(
                parameters, runner, inspect_resource,
                assess_admission=lambda **kw: {
                    "decision": "execute",
                    "system_convergence_plan": worktree_ensure.work_admission.plan_system_convergence(
                        parameters["system_convergence"]
                    ),
                },
                record_friction=self._record_friction, resolve_friction=self._resolve_friction,
                **kwargs,
            )

        with patch.dict(os.environ, {
            "GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes"),
            "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
            "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler-native"),
        }), patch.object(
            grips, "_validate_remote_materialization_target", return_value=str(provider),
        ), patch.object(grips, "_default_command_runner", side_effect=fixture_transport):
            def invoke():
                return acquire.acquire_work(params, ensure_worktree_fn=ensure, runner=original_runner)

            first = invoke()
            self.assertEqual("outcome_unknown", first["state"], first)
            self.assertIn("shallow boundary changed", first["error"])
            self.assertEqual("pending", first["object_import"]["state"])
            snapshot = first["object_import"]["preimage"]["shallow_snapshot"]
            self.assertEqual("true", snapshot["state"])
            self.assertTrue(acquire._exact_import_object_present(repo, head))
            self.assertFalse(target.exists())

            # The exact object is already available, but the boundary differs.
            # The pending replay must not skip the durable baseline comparison.
            second = invoke()
            self.assertEqual("outcome_unknown", second["state"], second)
            self.assertIn("preimage drifted", second["error"])
            self.assertEqual(first["object_import"], second["object_import"])
            self.assertFalse(target.exists())
            self.assertEqual(1, len(fetches))

            # A legacy preimage can recover a full repository only.
            legacy = dict(first["object_import"]["preimage"])
            legacy.pop("shallow_snapshot")
            self.assertFalse(acquire._fresh_base_import_scope_matches(legacy, first["object_import"]["preimage"]))
            self.assertTrue(acquire._fresh_base_import_scope_matches(legacy, {**legacy, "shallow_snapshot": {"state": "false"}}))

            # Fixture-only restoration of the original boundary demonstrates
            # that the legitimate object-presence replay does not refetch.
            boundary_path.write_bytes(boundary)
            restored = invoke()
            self.assertEqual("ready", restored["state"], restored)
            self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual(boundary, boundary_path.read_bytes())
            self.assertEqual(1, len(fetches))

    def test_native_fresh_lane_materializes_exact_protected_base_object(self) -> None:
        import grabowski_work_acquire as acquire

        cases = (
            "normal", "drift_before", "reply_lost", "crash", "absent_first",
            "drift_after", "expired", "ensure_interrupted", "target_conflict",
            "verified_remote_drift", "absent_drift", "post_inner_receipt", "canonical_advance",
        )
        for case in cases:
            with self.subTest(case=case):
                provider = self.root / f"fresh-provider-{case}"
                remote = self.root / f"fresh-remote-{case}.git"
                self._git(self.repo, "clone", "--no-hardlinks", str(self.repo), str(provider))
                self._git(provider, "config", "user.email", "tests@example.invalid")
                self._git(provider, "config", "user.name", "Grabowski Tests")
                (provider / "README.md").write_text(f"protected main {case}\n")
                self._git(provider, "add", "README.md")
                self._git(provider, "commit", "-m", f"protected main {case}")
                head = self._git(provider, "rev-parse", "HEAD").stdout.strip()
                self._git(provider, "init", "--bare", str(remote))
                self._git(provider, "push", str(remote), "HEAD:refs/heads/main")
                missing = subprocess.run(
                    ["git", "-C", str(self.repo), "cat-file", "-t", head],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(0, missing.returncode)
                if case == "drift_before":
                    self._git(remote, "update-ref", "refs/heads/main", self.head)
                target = self.worktree_root / f"fresh-{case}"
                params = {
                    "source_kind": "github_issue", "source_id": "test/repo#41",
                    "controller_actor": "test:controller", "repo": str(self.repo),
                    "base_head": head, "branch": f"feat/fresh-{case}",
                    "target_path": str(target), "purpose": "fresh protected base fixture",
                    "artifact_class": "implementation-worktree",
                    "retention_until_unix": self.retention_until,
                    "idempotency_key": f"fresh-protected-base-{case}", "ttl_seconds": 3600,
                }
                if case == "target_conflict":
                    target.mkdir()
                    (target / "sentinel").write_text("foreign checkout must stay")
                refs_before = self._git(
                    self.repo, "for-each-ref", "--format=%(objectname) %(refname)",
                ).stdout
                fetch_head_path = self.repo / ".git" / "FETCH_HEAD"
                fetch_head_before = fetch_head_path.read_bytes() if fetch_head_path.exists() else None
                original_runner = grips._default_command_runner
                fetches: list[list[str]] = []
                ensure_calls = 0

                def advance_remote():
                    (provider / "README.md").write_text(f"new protected main {case}\n")
                    self._git(provider, "add", "README.md")
                    self._git(provider, "commit", "-m", "protected main advances")
                    next_head = self._git(provider, "rev-parse", "HEAD").stdout.strip()
                    self._git(provider, "push", str(remote), "HEAD:refs/heads/main")
                    self.assertNotEqual(head, next_head)
                    return next_head

                def ensure(parameters, runner, inspect_resource, **kwargs):
                    nonlocal ensure_calls
                    ensure_calls += 1
                    if case in {"ensure_interrupted", "verified_remote_drift", "canonical_advance"} and ensure_calls == 2:
                        journal = acquire._read_state(pending_path)
                        self.assertEqual("FRESH_BASE_OBJECT_IMPORT_VERIFIED", journal["error_class"])
                        self.assertEqual("verified", journal["object_import"]["state"])
                        self.assertFalse(target.exists())
                        raise SystemExit("lost before inner ensure")
                    output = worktree_ensure.ensure_worktree(
                        parameters, runner, inspect_resource,
                        assess_admission=lambda **kw: {
                            "decision": "execute",
                            "system_convergence_plan": worktree_ensure.work_admission.plan_system_convergence(
                                parameters["system_convergence"]
                            ),
                        },
                        record_friction=self._record_friction, resolve_friction=self._resolve_friction,
                        **kwargs,
                    )
                    if case == "post_inner_receipt" and ensure_calls == 2:
                        self.assertTrue(target.exists())
                        self.assertTrue(acquire._fresh_base_import_has_inner_receipt(
                            acquire._normalize(params), acquire._read_state(pending_path)["lifecycle_source"],
                        ))
                        raise SystemExit("lost after persisted inner ensure receipt")
                    return output

                def fixture_transport(repo, argv, **kwargs):
                    # Only transport identity is supplied by the isolated provider.
                    # Git really imports the commit; no worktree or ref is mocked.
                    if "fetch" in argv:
                        fetches.append(argv)
                        journal = acquire._read_state(pending_path)
                        self.assertEqual("FRESH_BASE_OBJECT_IMPORT_PENDING", journal["error_class"])
                        self.assertEqual("outcome_unknown", journal["state"])
                        self.assertIsNone(journal["effect_observed"])
                        self.assertIsNone(journal.get("authority"))
                        self.assertEqual("fresh_protected_base", journal["object_import"]["kind"])
                        self.assertEqual("pending", journal["object_import"]["state"])
                        self.assertEqual(head, journal["object_import"]["target_head"])
                        self.assertEqual("main", journal["object_import"]["source_branch"])
                        self.assertEqual(len(fetches), journal["object_import"]["attempt_count"])
                        self.assertFalse(target.exists())
                        self.assertEqual(head, argv[-1])
                        self.assertIn("--no-write-fetch-head", argv)
                        self.assertIn("--refmap=", argv)
                        if case in {"absent_first", "absent_drift"} and len(fetches) == 1:
                            return {"returncode": 1, "timed_out": True, "stdout": "", "stderr": ""}
                    result = subprocess.run(
                        ["git", "-C", str(repo), *argv],
                        capture_output=True, text=True, check=False,
                    )
                    if "fetch" in argv:
                        self.assertEqual(0, result.returncode, result.stderr)
                        self.assertEqual(refs_before, self._git(
                            self.repo, "for-each-ref", "--format=%(objectname) %(refname)",
                        ).stdout)
                        self.assertEqual(self.head, self._git(self.repo, "rev-parse", "HEAD").stdout.strip())
                        self.assertEqual(
                            fetch_head_before,
                            fetch_head_path.read_bytes() if fetch_head_path.exists() else None,
                        )
                        self.assertFalse(target.exists())
                        if len(fetches) == 1:
                            if case == "crash":
                                raise SystemExit("lost fetch reply")
                            if case in {"reply_lost", "expired"}:
                                return {"returncode": 1, "timed_out": True, "stdout": "", "stderr": ""}
                            if case == "drift_after":
                                advance_remote()
                    return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

                with patch.dict(os.environ, {
                    "GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes"),
                    "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
                    "GROSSER_ADLER_STATE_ROOT": str(self.root / "adler-native"),
                }), patch.object(
                    grips, "_validate_remote_materialization_target", return_value=str(remote),
                ), patch.object(grips, "_default_command_runner", side_effect=fixture_transport):
                    lane_id = acquire._normalize(params)["lane_id"]
                    pending_path = acquire._state_root() / f"{lane_id}.json"

                    def invoke():
                        return acquire.acquire_work(params, ensure_worktree_fn=ensure, runner=original_runner)

                    if case in {
                        "crash", "ensure_interrupted", "verified_remote_drift",
                        "post_inner_receipt", "canonical_advance",
                    }:
                        with self.assertRaises(SystemExit):
                            invoke()
                        result = acquire._read_state(pending_path)
                    else:
                        result = invoke()

                    if case in {"drift_before", "target_conflict"}:
                        self.assertEqual("blocked", result["state"], result)
                        self.assertEqual([], fetches)
                        self.assertFalse(result["effect_observed"])
                        self.assertFalse(acquire._terminal_lane_resource_observation(result)[2])
                        if case == "target_conflict":
                            self.assertEqual("foreign checkout must stay", (target / "sentinel").read_text())
                        continue

                    if case != "normal":
                        self.assertEqual("outcome_unknown", result["state"], result)
                        expected_error = (
                            "FRESH_BASE_OBJECT_IMPORT_VERIFIED" if case in {
                                "ensure_interrupted", "verified_remote_drift",
                                "post_inner_receipt", "canonical_advance",
                            }
                            else "FRESH_BASE_OBJECT_IMPORT_PENDING"
                        )
                        self.assertEqual(expected_error, result["error_class"])
                        self.assertIsNone(result["effect_observed"])
                        self.assertIsNone(result.get("compensation"))
                        self.assertTrue(acquire._terminal_lane_resource_observation(result)[2])
                        self.assertEqual(case == "post_inner_receipt", target.exists())
                        original_journal = result["object_import"]
                        initial = original_journal["initial_lease_receipt_sha256"]
                        if case in {"verified_remote_drift", "absent_drift"}:
                            next_head = advance_remote()
                        if case == "canonical_advance":
                            self._git(self.repo, "commit", "--allow-empty", "-m", "canonical main advances")
                            self.assertNotEqual(self.head, self._git(self.repo, "rev-parse", "HEAD").stdout.strip())
                        if case == "absent_drift":
                            denied = invoke()
                            self.assertEqual("blocked", denied["state"], denied)
                            self.assertEqual("FRESH_BASE_IMPORT_OBSOLETE", denied["error_class"])
                            self.assertIsNone(denied.get("authority"))
                            self.assertFalse(target.exists())
                            self.assertEqual(1, len(fetches))
                            self.assertEqual(original_journal, denied["object_import"])
                            self.assertEqual(next_head, denied["fresh_import_resolution"]["observed_remote_head"])
                            self.assertFalse(denied["fresh_import_resolution"]["exact_object_present"])
                            self.assertEqual("not_established", denied["fresh_import_resolution"]["other_object_effects"])
                            self.assertFalse(acquire._terminal_lane_resource_observation(denied)[2])
                            replay = invoke()
                            self.assertEqual(denied["receipt_sha256"], replay["receipt_sha256"])
                            self.assertEqual(1, len(fetches))
                            continue
                        if case == "expired":
                            expiry = max(row["expires_at_unix"] for row in result["lease_receipt"]["leases"])
                            with patch.object(acquire.time, "time", return_value=expiry + 1):
                                result = invoke()
                        else:
                            result = invoke()
                        self.assertEqual(initial, result["object_import"]["initial_lease_receipt_sha256"])
                        if original_journal["state"] == "verified":
                            self.assertEqual(original_journal, result["object_import"])

                    self.assertEqual("ready", result["state"], result.get("error"))
                    self.assertEqual(2 if case == "absent_first" else 1, len(fetches))
                    self.assertEqual("verified", result["object_import"]["state"])
                    self.assertEqual(
                        "exact_commit_present_and_bound", result["object_import"]["last_readback"],
                    )
                    self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
                    self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
                    replay = invoke()
                    self.assertEqual("ready", replay["state"], replay.get("error"))
                    self.assertEqual(result["object_import"], replay["object_import"])
                    self.assertEqual(2 if case == "absent_first" else 1, len(fetches))

    def test_native_source_publication_serializes_existing_lane_and_recovers_lost_reply(self) -> None:
        import threading

        with self.native_same_checkout_fixture(
            variant="source-publication-journal", source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            ready = invoke(successor)
            self.assertEqual("ready", ready["state"], ready)
            lane_id = ready["lane_id"]
            path = acquire._state_root() / f"{lane_id}.json"
            old_path = acquire._state_root() / f"{prior['lane_id']}.json"
            historical = old_path.read_bytes()
            (target / "README.md").write_text("exact new source publication\\n")
            self._git(target, "add", "README.md")
            self._git(target, "commit", "-m", "exact new publication")
            head = self._git(target, "rev-parse", "HEAD").stdout.strip()
            remote_head = successor["base_head"]
            calls = []
            completed = threading.Event()
            entered = threading.Event()
            observed = []

            def compete():
                entered.set()
                with acquire._lane_lock(lane_id) as receipt_path:
                    observed.append(acquire._read_state(receipt_path)["source_publication"]["state"])
                completed.set()

            def publish(*, managed=False, skip_push=False):
                nonlocal remote_head
                self.assertTrue(managed)
                journal = acquire._read_state(path)["source_publication"]
                self.assertEqual("pending", journal["state"])
                self.assertEqual(head, journal["head"])
                self.assertEqual(lane_id, journal["lane_id"])
                calls.append(skip_push)
                if not skip_push:
                    thread = threading.Thread(target=compete, daemon=True)
                    thread.start()
                    self.assertTrue(entered.wait(2))
                    self.assertFalse(completed.wait(0.1))
                    remote_head = head
                    raise RuntimeError("lost remote publication reply")
                return {"head": head, "remote_head": remote_head,
                        "branch": params["branch"], "remote": "origin"}

            with patch.object(acquire, "_source_publication_remote_head", side_effect=lambda *a: remote_head):
                with self.assertRaisesRegex(RuntimeError, "lost remote publication reply"):
                    acquire.serialize_controller_branch_publication(target, params["branch"], head, "origin", publish)
                self.assertTrue(completed.wait(5))
                self.assertEqual(["pending"], observed)
                pending = acquire._read_state(path)
                self.assertEqual("pending", pending["source_publication"]["state"])
                self.assertEqual(ready["lease_receipt"], pending["lease_receipt"])
                self.assertEqual(head, remote_head)
                result = acquire.serialize_controller_branch_publication(target, params["branch"], head, "origin", publish)
                self.assertEqual(head, result["remote_head"])
                final = acquire._read_state(path)
                self.assertEqual("verified", final["source_publication"]["state"])
                self.assertEqual([False, True], calls)
                self.assertEqual(historical, old_path.read_bytes())

    def test_native_managed_branch_publish_exact_object_and_closeout_readback(self) -> None:
        for lost_reply in (False, True):
            with self.subTest(lost_reply=lost_reply), self.native_same_checkout_fixture(
                variant=f"native-publish-{lost_reply}", source_kind="github_issue",
            ) as (acquire, params, prior, successor, invoke, ensure, publication):
                target = Path(params["target_path"])
                ready = invoke({**successor, "ttl_seconds": 3600 if lost_reply else 120})
                self.assertEqual("ready", ready["state"], ready)
                lane_id = ready["lane_id"]
                lane_path = acquire._state_root() / f"{lane_id}.json"
                bare = self.root / f"native-publish-{lost_reply}.git"
                self._git(self.repo, "init", "--bare", str(bare))
                # The shared fixture can retain an origin stanza after a
                # failed subcase. Set the exact local fixture URL and fetch
                # refspec instead of relying on remote listing semantics.
                self._git(self.repo, "config", "--local", "--replace-all", "remote.origin.url", str(bare))
                self._git(self.repo, "config", "--local", "--replace-all",
                          "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")
                branch = params["branch"]
                self._git(target, "push", "origin", f"HEAD:refs/heads/{branch}")
                (target / "README.md").write_text("exact new commit")
                self._git(target, "add", "README.md")
                self._git(target, "commit", "-m", "bound source")
                head = self._git(target, "rev-parse", "HEAD").stdout.strip()
                pushes = []

                def real_git(repo, argv, **kwargs):
                    result = subprocess.run(
                        ["git", "-C", str(repo), *argv], capture_output=True,
                        text=True, check=False,
                    )
                    if "push" in argv:
                        pushes.append(argv)
                        journal = acquire._read_state(lane_path)["source_publication"]
                        self.assertEqual("pending", journal["state"])
                        self.assertEqual(head, journal["head"])
                        self.assertEqual(f"{head}:refs/heads/{branch}", argv[-1])
                        self.assertEqual(0, result.returncode, result.stderr)
                        if lost_reply:
                            return {"returncode": 124, "stdout": "", "stderr": "lost reply"}
                    # Match the native Grip runner wire contract, which
                    # strips trailing newlines before checkout orientation.
                    return {"returncode": result.returncode, "stdout": result.stdout.rstrip("\n"),
                            "stderr": result.stderr.rstrip("\n")}

                def pr_read(repo, *, pr_number, branch, head, required_state, require_ready_same_repo=False):
                    self.assertEqual(42, pr_number)
                    return {"repository": "test/repo", "pr_number": pr_number, "state": required_state,
                            "head_ref_name": branch, "head_sha": head}

                with patch.object(grips, "_validate_branch_publish_remote_target", return_value=None), patch.object(
                    acquire, "_git_runner", side_effect=real_git,
                ), patch.object(grips, "_default_command_runner", side_effect=real_git), patch.object(
                    acquire, "_github_pr_exact_head", side_effect=pr_read,
                ):
                    result = grips.run_grip(
                        "branch-publish",
                        {"repo": str(target), "branch": branch, "expected_head": head},
                        allow_mutation=True, command_runner=real_git,
                    )
                    self.assertEqual(1, len(pushes), result.get("output"))
                    self.assertEqual(head, self._git(bare, "rev-parse", f"refs/heads/{branch}").stdout.strip())
                    after = acquire._read_state(lane_path)
                    before_leases = [acquire._lease_snapshot(row, owner_id=ready["inputs"]["lease_owner_id"])
                                     for row in ready["lease_receipt"]["leases"]]
                    before_leases.sort(key=lambda row: row["resource_key"])
                    current_leases = acquire._source_publication_leases(after, minimum_remaining=0)
                    self.assertEqual(len(before_leases), len(current_leases))
                    for before, current in zip(before_leases, current_leases):
                        self.assertTrue(acquire._same_handoff_lease_generation(before, current))
                        if lost_reply:
                            self.assertEqual(before, current)
                        else:
                            self.assertGreater(current["expires_at_unix"], before["expires_at_unix"])
                    if lost_reply:
                        self.assertNotEqual("passed", result["receipt"]["status"])
                        self.assertEqual("pending", after["source_publication"]["state"])
                    else:
                        self.assertEqual("passed", result["receipt"]["status"], result["output"])
                        self.assertEqual("verified", after["source_publication"]["state"])
                        self.assertEqual(f"origin/{branch}", result["output"]["upstream"])
                    terminal = acquire._persist_terminal_closeout_impl(
                        lane_id, None, expected_receipt_sha256=None,
                        _published_pr={"expected_inputs": ready["inputs"], "pr_number": 42, "pr_origin": "updated"},
                    )
                    self.assertEqual("pr_updated", terminal["terminal_closeout"]["closeout_state"])
                    self.assertEqual("verified_by_closeout" if lost_reply else "verified",
                                     terminal["source_publication"]["state"])
                    self.assertFalse(acquire._terminal_lane_resource_observation(terminal)[2])
                    self.assertEqual(1, len(pushes))
                self._git(self.repo, "remote", "remove", "origin")

    def test_native_source_publication_readback_uses_hardened_transport(self) -> None:
        import grabowski_work_acquire as acquire

        ref = "refs/heads/feature"
        completed = types.SimpleNamespace(returncode=0, stdout=f"{self.head}\t{ref}\n", stderr="")
        with (
            patch.object(grips.grabowski_git_ssh, "trusted_git_cli_path", return_value="/trusted/git"),
            patch.object(grips.grabowski_git_ssh, "hardened_git_ssh_command", return_value="/trusted/ssh -F /dev/null"),
            patch.object(grips.subprocess, "run", return_value=completed) as run,
            patch.dict(os.environ, {"GIT_SSH_COMMAND": "/tmp/untrusted-shim"}),
        ):
            self.assertEqual(self.head, acquire._source_publication_remote_head(self.repo, "feature", "origin"))
        self.assertEqual(run.call_args.args[0][0], "/trusted/git")
        self.assertEqual(run.call_args.args[0][-4:], ["ls-remote", "--refs", "origin", ref])
        self.assertEqual(run.call_args.kwargs["env"]["GIT_SSH_COMMAND"], "/trusted/ssh -F /dev/null")
        self.assertEqual(run.call_args.kwargs["env"]["GIT_ALLOW_PROTOCOL"], "ssh")

    def test_native_source_publication_refuses_retired_controller(self) -> None:
        with self.native_same_checkout_fixture(
            variant="source-publication-terminal", source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            head = prior["terminal_closeout"]["published_pr"]["head_sha"]
            path = acquire._state_root() / f"{prior['lane_id']}.json"
            historical = path.read_bytes()
            with patch.object(acquire, "_source_publication_remote_head") as remote:
                with self.assertRaisesRegex(RuntimeError, "nonterminal controller lane"):
                    acquire.serialize_controller_branch_publication(
                        target, params["branch"], head, "origin",
                        lambda **kw: self.fail("terminal writer published"),
                    )
                remote.assert_not_called()
            self.assertEqual(historical, path.read_bytes())
            self.assertFalse(acquire._terminal_lane_resource_observation(prior)[2])

    def test_native_handoff_rejects_unproven_closeout_ancestry(self) -> None:
        with self.native_same_checkout_fixture(
            descendant_at_closeout=True, variant="descendant-proof-failure",
            source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            bound = prior["terminal_closeout"]["published_pr"]
            terminal, historical = bound["head_sha"], bound["published_head_sha"]
            receipt = acquire._state_root() / f"{prior['lane_id']}.json"
            before = receipt.read_bytes()
            original = acquire._git_runner
            def reject_missing_proof(repo, argv, **kwargs):
                if argv == ["--no-replace-objects", "merge-base", "--is-ancestor", terminal, historical]:
                    return {"returncode": 1, "stdout": "", "stderr": ""}
                return original(repo, argv, **kwargs)
            with patch.object(acquire, "_git_runner", side_effect=reject_missing_proof):
                result = invoke(successor)
            self.assertEqual("blocked", result["state"], result)
            self.assertIn("does not prove published ancestry", result["error"])
            self.assertFalse(result["effect_observed"])
            self.assertEqual(terminal, self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
            self.assertEqual(before, receipt.read_bytes())
            self.assertFalse(acquire._terminal_lane_resource_observation(result)[2])

    def test_native_stale_checkout_reuses_prior_definitive_denial(self) -> None:
        with self.native_same_checkout_fixture(
            advance=True, remote_only=True, variant="remote-only-previous-denial", source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            previous = prior["terminal_closeout"]["published_pr"]["head_sha"]
            # Reproduce the legacy pre-effect HEAD denial on the same inputs.
            with patch.object(acquire, "_derive_same_checkout_handoff",
                              side_effect=RuntimeError("Checkout HEAD precondition failed")):
                blocked = invoke(successor)
            self.assertEqual("CHECKOUT_HANDOFF_DENIED", blocked["error_class"])
            self.assertFalse(blocked["effect_observed"])
            self.assertEqual("complete", blocked["compensation"]["state"])
            self.assertFalse(acquire._terminal_lane_resource_observation(blocked)[2])
            self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result.get("error"))
            self.assertEqual(blocked["lane_id"], result["lane_id"])
            self.assertEqual(successor["base_head"], self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
            self.assertFalse(acquire._terminal_lane_resource_observation(prior)[2])

    def test_native_stale_checkout_recovers_after_exact_git_advance(self) -> None:
        with self.native_same_checkout_fixture(
            advance=True, remote_only=True, variant="remote-only-recover", source_kind="github_issue",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            head = successor["base_head"]
            old_receipt = acquire._state_root() / f"{prior['lane_id']}.json"
            historical = old_receipt.read_bytes()
            original = acquire._advance_same_checkout_handoff

            def interrupt(*args, **kwargs):
                original(*args, **kwargs)
                raise SystemExit("after Git advance before identity CAS")

            with patch.object(acquire, "_advance_same_checkout_handoff", side_effect=interrupt):
                with self.assertRaisesRegex(SystemExit, "after Git advance"):
                    invoke(successor)
            lane_id = acquire._normalize(successor)["lane_id"]
            pending = acquire._read_state(acquire._state_root() / f"{lane_id}.json")
            self.assertEqual("CHECKOUT_HANDOFF_PENDING", pending["error_class"])
            self.assertIsNone(pending.get("authority"))
            self.assertEqual(head, self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
            log = self._git(target, "reflog", "--format=%H").stdout
            # A now-exact checkout is read back, never advanced a second time.
            recovered = invoke(successor)
            self.assertEqual("ready", recovered["state"], recovered.get("recovery_blocker"))
            self.assertEqual(pending["checkout_handoff"], recovered["checkout_handoff"])
            self.assertEqual(log, self._git(target, "reflog", "--format=%H").stdout)
            self.assertEqual(historical, old_receipt.read_bytes())

    def test_native_stale_checkout_fences_partial_git_effect(self) -> None:
        import grabowski_post_merge_sync_apply as sync
        with self.native_same_checkout_fixture(
            advance=True, remote_only=True, variant="remote-only-partial",
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            previous = prior["terminal_closeout"]["published_pr"]["head_sha"]
            original = sync._run
            def interrupted(repo, runner, argv, **kwargs):
                if argv[:1] == ["update-ref"]:
                    raise RuntimeError("synthetic interruption before exact ref CAS")
                return original(repo, runner, argv, **kwargs)
            with patch.object(sync, "_run", side_effect=interrupted):
                pending = invoke(successor)
            self.assertEqual("outcome_unknown", pending["state"], pending)
            self.assertEqual("CHECKOUT_HANDOFF_PENDING", pending["error_class"])
            self.assertIsNone(pending.get("authority"))
            self.assertIsNone(pending.get("compensation"))
            self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())
            dirty = self._git(target, "status", "--porcelain").stdout
            self.assertTrue(dirty)
            # Do not reset a partially advanced tree or infer that the mutation
            # was absent. Its original journal must remain the recovery fence.
            again = invoke(successor)
            self.assertEqual("outcome_unknown", again["state"], again)
            self.assertIsNone(again.get("authority"))
            self.assertEqual(dirty, self._git(target, "status", "--porcelain").stdout)
            self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())

    def test_native_stale_checkout_denies_dirty_or_drifted_publication(self) -> None:
        for case in ("dirty", "unpublished"):
            with self.subTest(case=case), self.native_same_checkout_fixture(
                advance=True, remote_only=True, variant="stale-" + case, source_kind="github_issue",
            ) as (acquire, params, prior, successor, invoke, ensure, publication):
                target = Path(params["target_path"])
                previous = prior["terminal_closeout"]["published_pr"]["head_sha"]
                historical = (acquire._state_root() / f"{prior['lane_id']}.json").read_bytes()
                if case == "dirty":
                    (target / "README.md").write_text("uncommitted local work\n")
                else:
                    publication.side_effect = RuntimeError("live PR head drifted")
                result = invoke(successor)
                self.assertEqual("blocked", result["state"], result)
                self.assertFalse(result["effect_observed"])
                self.assertEqual(previous, self._git(target, "rev-parse", "HEAD").stdout.strip())
                self.assertFalse(acquire._terminal_lane_resource_observation(result)[2])
                self.assertEqual(historical, (acquire._state_root() / f"{prior['lane_id']}.json").read_bytes())
                if case == "dirty":
                    self.assertEqual("uncommitted local work\n", (target / "README.md").read_text())

    def test_native_descendant_handoff_rejects_non_descendant_or_unpublished(self) -> None:
        for case in ("divergent", "unpublished"):
            with self.subTest(case=case), self.native_same_checkout_fixture(
                advance=True, variant=case,
            ) as (acquire, params, prior, successor, invoke, ensure, publication):
                target = Path(params["target_path"])
                if case == "divergent":
                    # The target is clean and its ref exact, but does not contain
                    # the original terminal publication.
                    self._git(target, "reset", "--hard", self.head)
                    successor["base_head"] = self.head
                else:
                    publication.side_effect = RuntimeError("live PR head drifted")
                receipt_path = acquire._state_root() / f"{prior['lane_id']}.json"
                before = receipt_path.read_bytes()
                result = invoke(successor)
                self.assertEqual("blocked", result["state"], result)
                self.assertEqual(before, receipt_path.read_bytes())
                self.assertFalse(acquire._terminal_lane_resource_observation(result)[2])

    def test_native_archived_handoff_refuses_missing_recovery_ref(self) -> None:
        with self.native_same_checkout_fixture(
            advance=True, archived=True,
        ) as (acquire, params, prior, successor, invoke, ensure, publication):
            archive = checkouts._latest_archive_for_key(
                prior["worktree_receipt"]["lifecycle"]["checkout_key"]
            )
            self.assertIsNotNone(archive)
            self._git(self.repo, "update-ref", "-d", archive["recovery_refs"][0]["ref"])
            receipt = acquire._state_root() / f"{prior['lane_id']}.json"
            before = receipt.read_bytes()
            result = invoke(successor)
            self.assertEqual("blocked", result["state"], result)
            self.assertIn("archive recovery refs drifted", result["error"])
            self.assertEqual(before, receipt.read_bytes())
            self.assertFalse(acquire._terminal_lane_resource_observation(result)[2])

    def test_native_same_checkout_handoff_uses_existing_cas_and_transfers_pointer(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            pointer = target / ".adler" / "inbox.json"
            old_target = os.readlink(pointer)
            prior_receipt = Path(prior["worktree_receipt"]["durable_receipt_path"])
            before = prior_receipt.read_bytes()
            old_ensure = acquire._ensure_parameters(prior["inputs"], prior["lifecycle_source"])
            old_ensure["idempotency_key"] = "terminal-owner-new-key"
            old_ensure["base_head"] = successor["base_head"]
            def old_lease(key):
                return {"resource_key": key, "owner_id": prior["inputs"]["lease_owner_id"],
                        "expires_at_unix": int(time.time()) + 3600}
            with self.assertRaisesRegex(worktree_ensure.WorktreeEnsurePreflight, "terminal Work Lane"):
                self._ensure(old_ensure, inspect_lease=old_lease)
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            lane_id = result["lane_id"]
            self.assertNotEqual(prior["lane_id"], lane_id)
            self.assertEqual({"kind": "work_lane", "id": prior["lane_id"]}, result["inputs"]["source"])
            self.assertEqual({"kind": "work_lane", "id": lane_id}, result["lifecycle_source"])
            self.assertEqual("ALREADY_CORRECT", result["worktree_receipt"]["result_state"])
            lifecycle = result["worktree_receipt"]["lifecycle"]
            self.assertEqual(f"lane:{lane_id}", lifecycle["owner_id"])
            self.assertEqual("supersession", lifecycle["identity"]["action"])
            self.assertEqual(42, result["checkout_handoff"]["publication"]["pr_number"])
            self.assertEqual(prior["receipt_sha256"], result["checkout_handoff"]["predecessor_receipt_sha256"])
            self.assertNotEqual(old_target, os.readlink(pointer))
            self.assertEqual("configured", result["worktree_receipt"]["adler_sidecar"]["state"])
            self.assertTrue(os.readlink(pointer).endswith(f"{lane_id}.advice/adler.json"))
            self.assertFalse(lifecycle["automatic_cleanup_authorized"])
            self.assertEqual(before, prior_receipt.read_bytes())
            self.assertEqual(successor["base_head"], self._git(target, "rev-parse", "HEAD").stdout.strip())
            self.assertEqual("", self._git(target, "status", "--porcelain").stdout)
            replay = invoke(successor)
            self.assertEqual("ready", replay["state"], replay)
            self.assertEqual(result["checkout_handoff"], replay["checkout_handoff"])
            self.assertEqual(lifecycle["identity"], replay["worktree_receipt"]["lifecycle"]["identity"])
            # The successor can itself become a native terminal PR predecessor.
            closed = acquire._persist_terminal_closeout_impl(
                lane_id, None, expected_receipt_sha256=None,
                _published_pr={"expected_inputs": replay["inputs"], "pr_number": 42, "pr_origin": "updated"},
            )
            third = invoke({**successor, "source_id": lane_id, "idempotency_key": "native-third"})
            self.assertEqual("ready", third["state"], third)
            self.assertEqual(closed["receipt_sha256"], third["checkout_handoff"]["predecessor_receipt_sha256"])
            self.assertTrue(os.readlink(pointer).endswith(f"{third['lane_id']}.advice/adler.json"))
            historical = invoke(successor)
            self.assertEqual("terminal", historical["state"])
            self.assertIsNone(historical["authority"])
            self.assertNotIn("receipt_sha256", historical)
            self.assertEqual(closed["receipt_sha256"], historical["historical_receipt_sha256"])
            durable = acquire._read_state(acquire._state_root() / f"{lane_id}.json")
            self.assertEqual(closed["receipt_sha256"], durable["receipt_sha256"])
            self.assertEqual("ready", durable["state"])
            second_ensure = acquire._ensure_parameters(
                result["inputs"], result["lifecycle_source"], result["checkout_handoff"],
            )
            second_receipt = Path(result["worktree_receipt"]["durable_receipt_path"])
            second_bytes = second_receipt.read_bytes()
            latest_pointer = os.readlink(pointer)
            def stale_lease(key):
                return {"resource_key": key, "owner_id": result["inputs"]["lease_owner_id"],
                        "expires_at_unix": int(time.time()) + 3600}
            with patch.object(worktree_ensure, "_configure_adler_sidecar_pointer_with_live_lease") as sidecar:
                stale = self._ensure(second_ensure, inspect_lease=stale_lease)
                self.assertEqual("CHECKOUT_IDENTITY_REPLAY_DRIFT", stale["error_class"])
                with self.assertRaisesRegex(worktree_ensure.WorktreeEnsureAction, "identity has been superseded"):
                    worktree_ensure.ensure_worktree(
                        second_ensure, grips._default_command_runner, stale_lease,
                        recover_existing_only=True,
                    )
                sidecar.assert_not_called()
            self.assertEqual(second_bytes, second_receipt.read_bytes())
            self.assertEqual(latest_pointer, os.readlink(pointer))
            legacy = worktree_ensure._read_receipt(second_receipt)
            legacy.pop("lifecycle")
            worktree_ensure._write_receipt(second_receipt, legacy)
            legacy_bytes = second_receipt.read_bytes()
            stale = self._ensure(second_ensure, inspect_lease=stale_lease)
            self.assertEqual("CHECKOUT_IDENTITY_REPLAY_DRIFT", stale["error_class"])
            self.assertEqual(legacy_bytes, second_receipt.read_bytes())
            self.assertEqual(latest_pointer, os.readlink(pointer))

            closed_third = acquire._persist_terminal_closeout_impl(
                third["lane_id"], None, expected_receipt_sha256=None,
                _published_pr={"expected_inputs": third["inputs"], "pr_number": 42, "pr_origin": "updated"},
            )
            foreign_target = str(self.root / "unproven-inbox.json")
            pointer.unlink()
            pointer.symlink_to(foreign_target)
            fourth = invoke({**successor, "source_id": third["lane_id"], "idempotency_key": "native-fourth"})
            self.assertEqual("ready", fourth["state"], fourth)
            self.assertEqual("unavailable", fourth["worktree_receipt"]["adler_sidecar"]["state"])
            self.assertEqual(foreign_target, os.readlink(pointer))
            self.assertEqual(closed_third["receipt_sha256"], fourth["checkout_handoff"]["predecessor_receipt_sha256"])
            acquire._persist_terminal_closeout_impl(
                fourth["lane_id"], None, expected_receipt_sha256=None,
                _published_pr={"expected_inputs": fourth["inputs"], "pr_number": 42, "pr_origin": "updated"},
            )
            # Same path, branch and HEAD do not make a newly registered Git
            # worktree the physical predecessor.
            self._git(self.repo, "worktree", "remove", "--force", str(target))
            self._git(self.repo, "worktree", "add", str(target), params["branch"])
            replacement = invoke({**successor, "source_id": fourth["lane_id"], "idempotency_key": "native-replacement"})
            self.assertEqual("CHECKOUT_HANDOFF_DENIED", replacement["error_class"], replacement)
            self.assertFalse(replacement["effect_observed"])
            self.assertFalse((target / ".adler").exists())

    def test_native_same_checkout_handoff_legacy_crash_recovery_and_fail_closed(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure, publication):
            target = Path(params["target_path"])
            pointer = target / ".adler" / "inbox.json"
            original_target = os.readlink(pointer)
            key = prior["worktree_receipt"]["lifecycle"]["checkout_key"]
            def checkout_snapshot():
                with closing(checkouts._database()) as connection:
                    return list(connection.iterdump())
            before = checkout_snapshot()

            no_handoff = invoke({**successor, "source_kind": "direct", "source_id": "test:no-handoff",
                                 "idempotency_key": "missing-handoff"})
            self.assertEqual("blocked", no_handoff["state"], no_handoff)
            self.assertFalse(no_handoff["effect_observed"])
            self.assertEqual("complete", no_handoff["compensation"]["state"])
            self.assertEqual(before, checkout_snapshot())

            # Old owner can have a late, non-overlapping lease: check its
            # complete owner inventory, not merely the successor's path keys.
            late_key = f"path:{self.root / 'late-predecessor-resource'}"
            late = acquire.resources.acquire_resources(
                prior["inputs"]["lease_owner_id"], [late_key], purpose="isolated late lease",
                ttl_seconds=3600,
            )
            blocked = invoke(successor)
            self.assertEqual("CHECKOUT_HANDOFF_DENIED", blocked["error_class"], blocked)
            self.assertIn("live leases", blocked["error"])
            acquire.resources.release_resources(
                prior["inputs"]["lease_owner_id"], [late_key], expected_leases=late["leases"],
            )
            self.assertEqual(before, checkout_snapshot())

            # A late predecessor lease between the derivation and CAS must
            # fail before identity mutation, compensate only the new leases.
            raced = []
            def lease_race(parameters, runner, inspect_resource, **kwargs):
                raced.append(acquire.resources.acquire_resources(
                    prior["inputs"]["lease_owner_id"], [late_key], purpose="isolated CAS race",
                    ttl_seconds=3600,
                ))
                return ensure(parameters, runner, inspect_resource, **kwargs)
            race = invoke({**successor, "idempotency_key": "native-cas-race"}, lease_race)
            self.assertEqual("blocked", race["state"], race)
            self.assertEqual("CHECKOUT_HANDOFF_PREIMAGE_DENIED", race["worktree_receipt"]["error_class"])
            self.assertFalse(race["effect_observed"])
            self.assertEqual("complete", race["compensation"]["state"])
            self.assertEqual(before, checkout_snapshot())
            self.assertEqual(prior["inputs"]["lease_owner_id"], acquire.resources.inspect_resource(late_key)["owner_id"])
            acquire.resources.release_resources(
                prior["inputs"]["lease_owner_id"], [late_key], expected_leases=raced[0]["leases"],
            )

            saved_readback = publication.side_effect
            publication.side_effect = RuntimeError("PR closed or head drifted")
            blocked = invoke(successor)
            self.assertEqual("CHECKOUT_HANDOFF_DENIED", blocked["error_class"], blocked)
            self.assertEqual(before, checkout_snapshot())
            self.assertEqual(original_target, os.readlink(pointer))
            publication.side_effect = saved_readback

            # Reconstruct the legacy publication identity from exactly one
            # live PR and the existing observation digest.
            prior_path = acquire._state_root() / f"{prior['lane_id']}.json"
            legacy = acquire._read_state(prior_path)
            legacy["terminal_closeout"].pop("published_pr")
            prior = acquire._write_state(prior_path, legacy)
            self._git(self.repo, "remote", "add", "origin", "https://github.com/test/repo.git")
            real_run = acquire.operator._run
            def legacy_pr_list(argv, **kwargs):
                if argv[:3] == ["gh", "pr", "list"]:
                    return {"returncode": 0, "stdout": json.dumps([{
                        "number": 42, "headRefName": params["branch"],
                        "headRefOid": successor["base_head"],
                        "isCrossRepository": False, "isDraft": False,
                    }])}
                return real_run(argv, **kwargs)

            def interrupt_before_inner(*args, **kwargs):
                raise SystemExit("before inner ensure")

            with patch.object(acquire.operator, "_run", side_effect=legacy_pr_list):
                with self.assertRaisesRegex(SystemExit, "before inner ensure"):
                    invoke(successor, interrupt_before_inner)
                normalized = acquire._normalize(successor)
                lane_id = normalized["lane_id"]
                pending_path = acquire._state_root() / f"{lane_id}.json"
                pending = acquire._read_state(pending_path)
                self.assertEqual("CHECKOUT_HANDOFF_PENDING", pending["error_class"])
                self.assertEqual(prior["receipt_sha256"], pending["checkout_handoff"]["predecessor_receipt_sha256"])
                inner_path, _ = worktree_ensure._receipt_paths(
                    acquire._ensure_idempotency_key(lane_id, pending["checkout_handoff"])
                )
                self.assertFalse(inner_path.exists())
                self.assertEqual(before, checkout_snapshot())

                with patch.object(checkouts, "_reserve_checkout_lifecycle",
                                  side_effect=SystemExit("after identity reservation")):
                    with self.assertRaisesRegex(SystemExit, "after identity reservation"):
                        invoke(successor)
                self.assertEqual("intent", worktree_ensure._read_receipt(inner_path)["state"])
                self.assertEqual(original_target, os.readlink(pointer))
                real_write = worktree_ensure._write_receipt
                def interrupt_before_complete(path, record):
                    if path == inner_path and record["state"] == "complete":
                        raise SystemExit("after sidecar effect")
                    return real_write(path, record)
                with patch.object(worktree_ensure, "_write_receipt", side_effect=interrupt_before_complete):
                    with self.assertRaisesRegex(SystemExit, "after sidecar effect"):
                        invoke(successor)
                self.assertTrue(os.readlink(pointer).endswith(f"{lane_id}.advice/adler.json"))
                result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual("ALREADY_CORRECT", result["worktree_receipt"]["result_state"])
            self.assertTrue(result["interrupted_ensure_recovery"]["same_lease_generations"])
            self.assertFalse(result["interrupted_ensure_recovery"]["git_create_repeated"])
            self.assertEqual(pending["checkout_handoff"], result["checkout_handoff"])
            self.assertEqual(f"lane:{lane_id}", checkouts._strict_lifecycle_binding(key)["owner_id"])
            self.assertEqual("", self._git(target, "status", "--porcelain").stdout)

    def test_native_handoff_retries_same_inputs_after_no_effect_denial(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure, publication):
            late_key = f"path:{self.root / 'late-predecessor-retry'}"
            def lease_race(parameters, runner, inspect_resource, **kwargs):
                acquire.resources.acquire_resources(
                    prior["inputs"]["lease_owner_id"], [late_key],
                    purpose="isolated CAS race", ttl_seconds=3600,
                )
                return ensure(parameters, runner, inspect_resource, **kwargs)
            denied = invoke(successor, lease_race)
            self.assertEqual("blocked", denied["state"], denied)
            self.assertFalse(denied["effect_observed"])
            self.assertEqual("CHECKOUT_HANDOFF_PREIMAGE_DENIED", denied["worktree_receipt"]["error_class"])
            denied_path = Path(denied["worktree_receipt"]["durable_receipt_path"])
            denied_bytes = denied_path.read_bytes()
            lease = acquire.resources.inspect_resource(late_key)
            acquire.resources.release_resources(
                prior["inputs"]["lease_owner_id"], [late_key], expected_leases=[lease],
            )
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual(denied["lane_id"], result["lane_id"])
            self.assertNotEqual(str(denied_path), result["worktree_receipt"]["durable_receipt_path"])
            self.assertEqual(denied_bytes, denied_path.read_bytes())

    def test_native_handoff_recovers_interrupted_no_effect_denial(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure, publication):
            late_key = f"path:{self.root / 'late-predecessor-crash'}"
            captured = {}
            def interrupted(parameters, runner, inspect_resource, **kwargs):
                acquire.resources.acquire_resources(
                    prior["inputs"]["lease_owner_id"], [late_key],
                    purpose="isolated CAS race", ttl_seconds=3600,
                )
                captured.update(ensure(parameters, runner, inspect_resource, **kwargs))
                raise SystemExit("after complete denial")
            with self.assertRaisesRegex(SystemExit, "after complete denial"):
                invoke(successor, interrupted)
            self.assertEqual("CHECKOUT_HANDOFF_PREIMAGE_DENIED", captured["error_class"])
            denied_path = Path(captured["durable_receipt_path"])
            denied_bytes = denied_path.read_bytes()
            lease = acquire.resources.inspect_resource(late_key)
            acquire.resources.release_resources(
                prior["inputs"]["lease_owner_id"], [late_key], expected_leases=[lease],
            )
            recovered = invoke(successor)
            self.assertEqual("blocked", recovered["state"], recovered)
            self.assertFalse(recovered["effect_observed"])
            self.assertEqual("complete", recovered["compensation"]["state"])
            self.assertEqual(captured["durable_receipt_sha256"], recovered["worktree_receipt"]["durable_receipt_sha256"])
            self.assertIsNone(recovered.get("authority"))
            for key in recovered["inputs"]["resource_keys"]:
                self.assertIsNone(acquire.resources.inspect_resource(key))
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual(recovered["lane_id"], result["lane_id"])
            self.assertNotEqual(str(denied_path), result["worktree_receipt"]["durable_receipt_path"])
            self.assertEqual(denied_bytes, denied_path.read_bytes())

    def test_native_handoff_recovers_interrupted_denial_after_lease_expiry(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure, publication):
            late_key = f"path:{self.root / 'late-predecessor-crash-expired'}"
            captured = {}
            def interrupted(parameters, runner, inspect_resource, **kwargs):
                acquire.resources.acquire_resources(
                    prior["inputs"]["lease_owner_id"], [late_key],
                    purpose="isolated CAS race", ttl_seconds=3600,
                )
                captured.update(ensure(parameters, runner, inspect_resource, **kwargs))
                raise SystemExit("after complete denial")
            with self.assertRaisesRegex(SystemExit, "after complete denial"):
                invoke(successor, interrupted)
            self.assertEqual("CHECKOUT_HANDOFF_PREIMAGE_DENIED", captured["error_class"])
            normalized = acquire._normalize(successor)
            pending = acquire._read_state(acquire._state_root() / f"{normalized['lane_id']}.json")
            expiry = max(row["expires_at_unix"] for row in pending["lease_receipt"]["leases"])
            late = acquire.resources.inspect_resource(late_key)
            acquire.resources.release_resources(
                prior["inputs"]["lease_owner_id"], [late_key], expected_leases=[late],
            )
            with patch.object(acquire.time, "time", return_value=expiry + 1):
                recovered = invoke(successor)
                self.assertEqual("blocked", recovered["state"], recovered)
                self.assertFalse(recovered["effect_observed"])
                self.assertEqual("complete", recovered["compensation"]["state"])
                self.assertFalse(recovered["interrupted_ensure_recovery"]["same_lease_generations"])
                self.assertTrue(recovered["interrupted_ensure_recovery"]["fresh_lease_authority"])
                self.assertIsNone(recovered.get("authority"))
                for key in normalized["resource_keys"]:
                    self.assertIsNone(acquire.resources.inspect_resource(key))
                result = invoke(successor)
                self.assertEqual("ready", result["state"], result)

    def test_native_handoff_recovers_interrupted_denial_after_partial_lease_loss(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure, publication):
            late_key = f"path:{self.root / 'late-predecessor-partial-loss'}"
            captured = {}

            def interrupted(parameters, runner, inspect_resource, **kwargs):
                acquire.resources.acquire_resources(
                    prior["inputs"]["lease_owner_id"], [late_key],
                    purpose="isolated CAS race", ttl_seconds=3600,
                )
                captured.update(ensure(parameters, runner, inspect_resource, **kwargs))
                raise SystemExit("after complete denial")

            with self.assertRaisesRegex(SystemExit, "after complete denial"):
                invoke(successor, interrupted)
            self.assertEqual("CHECKOUT_HANDOFF_PREIMAGE_DENIED", captured["error_class"])
            denied_path = Path(captured["durable_receipt_path"])
            denied_bytes = denied_path.read_bytes()
            normalized = acquire._normalize(successor)
            owner = normalized["lease_owner_id"]
            pending = acquire._read_state(acquire._state_root() / f"{normalized['lane_id']}.json")
            self.assertEqual([], pending["lease_receipt"]["preserved"])
            key = f"path:{params['target_path']}"
            other_keys = [resource for resource in normalized["resource_keys"] if resource != key]
            self.assertTrue(other_keys)
            lost = acquire.resources.inspect_resource(key)
            acquire.resources.release_resources(owner, [key], expected_leases=[lost])
            for resource in other_keys:
                self.assertEqual(owner, acquire.resources.inspect_resource(resource)["owner_id"])
            late = acquire.resources.inspect_resource(late_key)
            acquire.resources.release_resources(
                prior["inputs"]["lease_owner_id"], [late_key], expected_leases=[late],
            )
            recovered = invoke(successor)
            self.assertEqual("blocked", recovered["state"], recovered)
            self.assertFalse(recovered["effect_observed"])
            self.assertTrue(recovered["interrupted_ensure_recovery"]["fresh_lease_authority"])
            self.assertEqual("complete", recovered["compensation"]["state"])
            self.assertEqual([], recovered["compensation"]["preserved_resource_keys"])
            self.assertIsNone(recovered.get("authority"))
            for resource in normalized["resource_keys"]:
                self.assertIsNone(acquire.resources.inspect_resource(resource))
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual(recovered["lane_id"], result["lane_id"])
            self.assertNotEqual(str(denied_path), result["worktree_receipt"]["durable_receipt_path"])
            self.assertEqual(denied_bytes, denied_path.read_bytes())

    def test_native_handoff_withholds_authority_after_lease_loss(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure, publication):
            key = f"path:{params['target_path']}"
            original = worktree_ensure._configure_adler_sidecar_pointer_with_live_lease
            def loss(inputs, inspect_lease, **kwargs):
                owner = inputs["lease_owner_id"]
                live = acquire.resources.inspect_resource(key)
                self.assertIsNotNone(live)
                self.assertEqual(owner, live["owner_id"])
                acquire.resources.release_resources(owner, [key], expected_leases=[live])
                return original(inputs, inspect_lease, **kwargs)
            with patch.object(worktree_ensure, "_configure_adler_sidecar_pointer_with_live_lease", side_effect=loss):
                pending = invoke(successor)
            self.assertEqual("outcome_unknown", pending["state"], pending)
            self.assertEqual("CHECKOUT_HANDOFF_PENDING", pending["error_class"])
            self.assertIsNone(pending.get("authority"))
            self.assertIsNone(acquire.resources.inspect_resource(key))
            recovered = invoke(successor)
            self.assertEqual("ready", recovered["state"], recovered)
            self.assertEqual(pending["checkout_handoff"], recovered["checkout_handoff"])
            self.assertIsNotNone(recovered.get("authority"))
            self.assertEqual(recovered["inputs"]["lease_owner_id"], acquire.resources.inspect_resource(key)["owner_id"])

    def test_same_path_successor_preserves_unprotected_terminal_reuse(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            target = Path(params["target_path"])
            self._git(self.repo, "worktree", "remove", "--force", str(target))
            self._git(self.repo, "branch", "-D", params["branch"])
            self.assertFalse(target.exists())
            expiry = params["retention_until_unix"]
            successor = {**successor, "retention_until_unix": expiry + 86400}
            # A missing checkout alone does not permit overriding protected
            # retention, even when both path and branch are absent.
            protected = invoke(successor)
            self.assertEqual("blocked", protected["state"])
            self.assertFalse(protected["effect_observed"])
            self.assertFalse(target.exists())
            calls = publication.call_count
            with patch.object(acquire.time, "time", return_value=expiry + 1):
                result = invoke(successor)
            self.assertEqual("ready", result["state"], result.get("error"))
            self.assertNotIn("checkout_handoff", result)
            self.assertEqual(successor["source_id"], result["lifecycle_source"]["id"])
            self.assertEqual("CREATED", result["worktree_receipt"]["result_state"])
            self.assertEqual("terminal_reuse", result["worktree_receipt"]["lifecycle"]["identity"]["action"])
            self.assertEqual(calls, publication.call_count)

    def test_native_handoff_cas_excludes_concurrent_resource_writer(self) -> None:
        import sqlite3
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            original = acquire._validate_same_checkout_handoff_cas
            def contend(*args, **kwargs):
                original(*args, **kwargs)
                with closing(sqlite3.connect(acquire.resources.RESOURCE_DB, timeout=0)) as competitor:
                    with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        competitor.execute("BEGIN IMMEDIATE")
            with patch.object(acquire, "_validate_same_checkout_handoff_cas", side_effect=contend) as validated:
                result = invoke(successor)
            validated.assert_called_once()
            self.assertEqual("ready", result["state"], result)
            with closing(sqlite3.connect(acquire.resources.RESOURCE_DB, timeout=0)) as competitor:
                competitor.execute("BEGIN IMMEDIATE")
                competitor.rollback()

    def _assert_native_handoff_recovers_after_publication_drift(self, *, expired: bool) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            with patch.object(checkouts, "_reserve_checkout_lifecycle",
                              side_effect=SystemExit("after identity reservation")):
                with self.assertRaisesRegex(SystemExit, "after identity reservation"):
                    invoke(successor)
            lane_id = acquire._normalize(successor)["lane_id"]
            pending_path = acquire._state_root() / f"{lane_id}.json"
            pending = acquire._read_state(pending_path)
            expiry = max(row["expires_at_unix"] for row in pending["lease_receipt"]["leases"])
            publication.side_effect = RuntimeError("PR closed after committed identity reservation")
            calls = publication.call_count
            if expired:
                with patch.object(acquire.time, "time", return_value=expiry + 1):
                    recovered = invoke(successor)
            else:
                recovered = invoke(successor)
            self.assertEqual("ready", recovered["state"], recovered.get("recovery_blocker"))
            self.assertEqual(calls, publication.call_count)
            self.assertEqual(pending["checkout_handoff"], recovered["checkout_handoff"])
            self.assertEqual(expired, recovered["interrupted_ensure_recovery"]["fresh_lease_authority"])
            self.assertEqual("ALREADY_CORRECT", recovered["worktree_receipt"]["result_state"])
            self.assertEqual("active", recovered["worktree_receipt"]["lifecycle"]["identity"]["state"])
            self.assertEqual("", self._git(Path(params["target_path"]), "status", "--porcelain").stdout)

    def test_native_handoff_recovers_committed_cas_after_pr_closure(self) -> None:
        self._assert_native_handoff_recovers_after_publication_drift(expired=False)

    def test_native_handoff_recovers_expired_committed_cas_after_pr_closure(self) -> None:
        self._assert_native_handoff_recovers_after_publication_drift(expired=True)

    def test_native_handoff_pre_cas_recovery_still_requires_live_publication(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            def interrupt(*args, **kwargs):
                raise SystemExit("before identity CAS")
            with self.assertRaisesRegex(SystemExit, "before identity CAS"):
                invoke(successor, interrupt)
            lane_id = acquire._normalize(successor)["lane_id"]
            pending_path = acquire._state_root() / f"{lane_id}.json"
            pending = acquire._read_state(pending_path)
            with closing(checkouts._database()) as connection:
                before = list(connection.iterdump())
            target = Path(params["target_path"])
            pointer = os.readlink(target / ".adler/inbox.json")
            publication.side_effect = RuntimeError("PR closed before identity reservation")
            result = invoke(successor)
            self.assertEqual("outcome_unknown", result["state"])
            self.assertIn("PR closed before identity reservation", result["recovery_blocker"])
            with closing(checkouts._database()) as connection:
                self.assertEqual(before, list(connection.iterdump()))
            self.assertEqual(pointer, os.readlink(target / ".adler/inbox.json"))
            self.assertEqual(pending, acquire._read_state(pending_path))

    def test_native_handoff_reacquires_expired_leases_after_reservation(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            with patch.object(checkouts, "_reserve_checkout_lifecycle",
                              side_effect=SystemExit("after identity reservation")):
                with self.assertRaisesRegex(SystemExit, "after identity reservation"):
                    invoke(successor)
            normalized = acquire._normalize(successor)
            pending_path = acquire._state_root() / f"{normalized['lane_id']}.json"
            pending = acquire._read_state(pending_path)
            expiry = max(row["expires_at_unix"] for row in pending["lease_receipt"]["leases"])
            original = pending["lease_receipt"]["leases"]
            with patch.object(acquire.time, "time", return_value=expiry + 1):
                result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual(pending["checkout_handoff"], result["checkout_handoff"])
            self.assertEqual(pending["lease_receipt"], result["handoff_recovery_original_lease_receipt"])
            for before, after in zip(original, result["lease_receipt"]["leases"]):
                self.assertNotEqual(before["metadata_sha256"], after["metadata_sha256"])
                self.assertGreater(after["acquired_at_unix"], before["expires_at_unix"])
            self.assertFalse(result["interrupted_ensure_recovery"]["same_lease_generations"])
            self.assertTrue(result["interrupted_ensure_recovery"]["fresh_lease_authority"])
            self.assertEqual("ALREADY_CORRECT", result["worktree_receipt"]["result_state"])

    def test_native_handoff_expired_after_sidecar_recovers_lost_lease_reply(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            normalized = acquire._normalize(successor)
            lane_id = normalized["lane_id"]
            pending_path = acquire._state_root() / f"{lane_id}.json"
            real_write = worktree_ensure._write_receipt
            def interrupt_complete(path, record):
                if record["state"] == "complete":
                    raise SystemExit("after sidecar effect")
                return real_write(path, record)
            with patch.object(worktree_ensure, "_write_receipt", side_effect=interrupt_complete):
                with self.assertRaisesRegex(SystemExit, "after sidecar effect"):
                    invoke(successor)
            pending = acquire._read_state(pending_path)
            expiry = max(row["expires_at_unix"] for row in pending["lease_receipt"]["leases"])
            pointer = Path(params["target_path"]) / ".adler/inbox.json"
            self.assertTrue(os.readlink(pointer).endswith(f"{lane_id}.advice/adler.json"))
            lost = []
            def lost_reply(*args, **kwargs):
                lost.append(acquire.resources.acquire_resources(*args, **kwargs))
                raise SystemExit("after lease acquisition")
            with patch.object(acquire.time, "time", return_value=expiry + 1):
                with self.assertRaisesRegex(SystemExit, "after lease acquisition"):
                    acquire.acquire_work(successor, acquire_resources_fn=lost_reply,
                        ensure_worktree_fn=ensure_fn, runner=acquire._git_runner)
                self.assertEqual("acquiring", acquire._read_state(pending_path)["handoff_recovery_lease"]["state"])
                result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual(pending["checkout_handoff"], result["checkout_handoff"])
            self.assertEqual([row["metadata_sha256"] for row in lost[0]["leases"]],
                             [row["metadata_sha256"] for row in result["lease_receipt"]["leases"]])
            self.assertTrue(result["interrupted_ensure_recovery"]["fresh_lease_authority"])
            self.assertTrue(os.readlink(pointer).endswith(f"{lane_id}.advice/adler.json"))

    def test_native_handoff_expired_recovery_rejects_foreign_lease(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            with patch.object(checkouts, "_reserve_checkout_lifecycle",
                              side_effect=SystemExit("after identity reservation")):
                with self.assertRaisesRegex(SystemExit, "after identity reservation"):
                    invoke(successor)
            normalized = acquire._normalize(successor)
            pending_path = acquire._state_root() / f"{normalized['lane_id']}.json"
            pending = acquire._read_state(pending_path)
            expiry = max(row["expires_at_unix"] for row in pending["lease_receipt"]["leases"])
            pointer = Path(params["target_path"]) / ".adler/inbox.json"
            old_pointer = os.readlink(pointer)
            key = pending["lease_receipt"]["leases"][0]["resource_key"]
            with patch.object(acquire.time, "time", return_value=expiry + 1):
                # An unrelated owner may legitimately reserve the resource
                # after expiry; recovery cannot reclaim or disturb that lease.
                other = acquire.resources.acquire_resources(
                    "operator:foreign-recovery-test", [key],
                    purpose="foreign live lease", ttl_seconds=3600,
                )
                before = pending_path.read_bytes()
                result = invoke(successor)
                self.assertEqual("outcome_unknown", result["state"], result)
                self.assertEqual(before, pending_path.read_bytes())
                self.assertEqual("operator:foreign-recovery-test", acquire.resources.inspect_resource(key)["owner_id"])
                self.assertEqual(old_pointer, os.readlink(pointer))
                acquire.resources.release_resources(
                    "operator:foreign-recovery-test", [key], expected_leases=other["leases"],
                )
                recovered = invoke(successor)
            self.assertEqual("ready", recovered["state"], recovered)

    def test_native_handoff_recovers_with_guarded_lease_renewal(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            with patch.object(checkouts, "_reserve_checkout_lifecycle",
                              side_effect=SystemExit("after identity reservation")):
                with self.assertRaisesRegex(SystemExit, "after identity reservation"):
                    invoke(successor)
            normalized = acquire._normalize(successor)
            pending_path = acquire._state_root() / f"{normalized['lane_id']}.json"
            pending = acquire._read_state(pending_path)
            self.assertEqual("CHECKOUT_HANDOFF_PENDING", pending["error_class"])
            expiry = min(row["expires_at_unix"] for row in pending["lease_receipt"]["leases"])
            original = pending["lease_receipt"]["leases"]
            with patch.object(acquire.time, "time", return_value=expiry - 15):
                result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            self.assertEqual(pending["checkout_handoff"], result["checkout_handoff"])
            self.assertEqual(pending["lease_receipt"], result["handoff_recovery_original_lease_receipt"])
            for before, after in zip(original, result["lease_receipt"]["leases"]):
                self.assertEqual(before["acquired_at_unix"], after["acquired_at_unix"])
                self.assertEqual(before["metadata_sha256"], after["metadata_sha256"])
                self.assertGreater(after["expires_at_unix"], before["expires_at_unix"])
            self.assertTrue(result["interrupted_ensure_recovery"]["same_lease_generations"])
            self.assertEqual("ALREADY_CORRECT", result["worktree_receipt"]["result_state"])

    def test_native_success_replay_rejects_physical_replacement(self) -> None:
        with self.native_same_checkout_fixture() as (acquire, params, prior, successor, invoke, ensure_fn, publication):
            result = invoke(successor)
            self.assertEqual("ready", result["state"], result)
            target = Path(params["target_path"])
            lifecycle = result["worktree_receipt"]["lifecycle"]
            receipt = Path(result["worktree_receipt"]["durable_receipt_path"])
            original_receipt = receipt.read_bytes()
            args = acquire._ensure_parameters(result["inputs"], result["lifecycle_source"], result["checkout_handoff"])
            valid = self._ensure(args, inspect_lease=acquire.resources.inspect_resource)
            self.assertEqual("ALREADY_CORRECT", valid["result_state"])
            self.assertEqual(original_receipt, receipt.read_bytes())
            self._git(self.repo, "worktree", "remove", "--force", str(target))
            self._git(self.repo, "worktree", "add", str(target), params["branch"])
            self.assertFalse((target / ".adler").exists())
            with self.assertRaises(worktree_ensure.physical_checkout.PhysicalCheckoutIdentityError):
                worktree_ensure.physical_checkout.verify_physical_checkout_identity(lifecycle["physical_checkout"])
            replay = self._ensure(args, inspect_lease=acquire.resources.inspect_resource)
            self.assertEqual("CONFLICT", replay["result_state"])
            self.assertEqual("CHECKOUT_IDENTITY_REPLAY_DRIFT", replay["error_class"])
            self.assertFalse((target / ".adler").exists())
            self.assertEqual(original_receipt, receipt.read_bytes())

    def test_caller_supersession_digest_cannot_authorize_handoff(self) -> None:
        import grabowski_work_acquire as acquire

        old = self._parameters(key="old-replay-owner", owner="lane:" + "a" * 32)
        new = self._parameters(key="new-replay-owner", owner="lane:" + "b" * 32)
        old.update(source_kind="work_lane", source_id="a" * 32)
        new.update(source_kind="work_lane", source_id="b" * 32)
        def lease(owner):
            return lambda key: {"resource_key": key, "owner_id": owner,
                                "expires_at_unix": int(time.time()) + 3600}
        first = self._ensure(old, inspect_lease=lease(old["lease_owner_id"]))
        lifecycle = first["lifecycle"]
        proof = {
            "schema_version": 1, "expected_checkout_key": lifecycle["checkout_key"],
            "expected_generation_id": lifecycle["identity"]["generation_id"],
            "expected_archive_id": None, "expected_owner_id": old["lease_owner_id"],
            "expected_head": self.head, "expected_branch": old["branch"],
            "authorized_by_owner_id": old["lease_owner_id"],
            "handoff_receipt_sha256": "a" * 64, "new_owner_id": new["lease_owner_id"],
            "reason": "forged owner handoff",
        }
        def snapshot():
            with closing(checkouts._database()) as connection:
                return list(connection.iterdump())
        before = snapshot()
        new["identity_supersession"] = proof
        with self.assertRaisesRegex(worktree_ensure.WorktreeEnsurePreflight, "server-verified"):
            self._ensure(new, inspect_lease=lease(new["lease_owner_id"]))
        proof["reason"] = acquire.SAME_CHECKOUT_HANDOFF_REASON
        with patch.dict(os.environ, {"GRABOWSKI_WORK_LANE_ROOT": str(self.root / "lanes")}):
            with self.assertRaisesRegex(RuntimeError, "journal is missing"):
                self._ensure(new, inspect_lease=lease(new["lease_owner_id"]))
        self.assertEqual(before, snapshot())
        self.assertEqual(old["lease_owner_id"], checkouts._strict_lifecycle_binding(
            lifecycle["checkout_key"])["owner_id"])

    def test_successful_replay_excludes_concurrent_identity_writer(self) -> None:
        import sqlite3

        lane_id = "d" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(key="adler-replay-lock", owner=owner)
        parameters.update(source_kind="work_lane", source_id=lane_id)

        def lane_lease(key):
            return {
                "resource_key": key, "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(self.root / "old-adler")}):
            created = self._ensure(parameters, inspect_lease=lane_lease)
        self.assertEqual(created["result_state"], "CREATED")
        original = worktree_ensure._configure_adler_sidecar_pointer

        def contend(*args, **kwargs):
            with closing(sqlite3.connect(checkouts.CHECKOUT_DB, timeout=0)) as competitor:
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    competitor.execute("BEGIN IMMEDIATE")
            return original(*args, **kwargs)

        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(self.root / "new-adler")}), patch.object(
            worktree_ensure, "_configure_adler_sidecar_pointer", side_effect=contend,
        ) as sidecar:
            replay = self._ensure(parameters, inspect_lease=lane_lease)
        sidecar.assert_called_once()
        self.assertEqual(replay["result_state"], "CREATED")
        self.assertEqual(replay["adler_sidecar"]["state"], "configured")
        with closing(sqlite3.connect(checkouts.CHECKOUT_DB, timeout=0)) as competitor:
            competitor.execute("BEGIN IMMEDIATE")
            competitor.rollback()

    def test_successful_replay_reconfigures_current_adler_pointer(self) -> None:
        lane_id = "c" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(
            key="adler-sidecar-replay",
            branch="feat/adler-sidecar-replay",
            target=self.worktree_root / "adler-sidecar-replay",
            owner=owner,
        )
        parameters["source_kind"] = "work_lane"
        parameters["source_id"] = lane_id
        state_root = self.root / "adler-replay-state"

        def lane_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(state_root)}):
            created = self._ensure(parameters, inspect_lease=lane_lease)
        self.assertEqual(created["adler_sidecar"]["state"], "configured")
        sidecar = Path(str(parameters["target_path"])) / ".adler"
        first_target = os.readlink(sidecar / "inbox.json")

        next_state_root = self.root / "adler-replay-state-next"
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(next_state_root)}):
            replayed = self._ensure(parameters, inspect_lease=lane_lease)

        expected = next_state_root.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        self.assertTrue(replayed["replayed"])
        self.assertEqual(replayed["adler_sidecar"]["state"], "configured")
        self.assertNotEqual(first_target, str(expected))
        self.assertEqual(os.readlink(sidecar / "inbox.json"), str(expected))
        self.assertEqual(
            replayed["durable_receipt_sha256"], created["durable_receipt_sha256"]
        )

        third_state_root = self.root / "adler-replay-state-third"
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(third_state_root)}):
            replayed_again = self._ensure(parameters, inspect_lease=lane_lease)

        third_expected = (
            third_state_root.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        )
        self.assertTrue(replayed_again["replayed"])
        self.assertEqual(replayed_again["adler_sidecar"]["state"], "configured")
        self.assertEqual(os.readlink(sidecar / "inbox.json"), str(third_expected))
        self.assertEqual(
            replayed_again["durable_receipt_sha256"], created["durable_receipt_sha256"]
        )
        provenance_path = Path(created["durable_receipt_path"]).with_suffix(
            ".adler-sidecar-provenance"
        )
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
        self.assertIn(str(expected), provenance["evidence"]["trusted_targets"])
        self.assertIn(str(third_expected), provenance["evidence"]["trusted_targets"])


    def test_interrupted_sidecar_configuration_preserves_provenance_for_root_change(self) -> None:
        lane_id = "4" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(
            key="adler-sidecar-interrupted-provenance",
            branch="feat/adler-sidecar-interrupted-provenance",
            target=self.worktree_root / "adler-sidecar-interrupted-provenance",
            owner=owner,
        )
        parameters["source_kind"] = "work_lane"
        parameters["source_id"] = lane_id

        def live_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        first_state_root = self.root / "adler-interrupted-state-a"
        with patch.dict(
            os.environ,
            {
                "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
                "GROSSER_ADLER_STATE_ROOT": str(first_state_root),
            },
        ), patch.object(
            worktree_ensure,
            "_bind_checkout_lifecycle",
            side_effect=SystemExit("simulated process loss after sidecar mutation"),
        ):
            with self.assertRaises(SystemExit):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    live_lease,
                    record_friction=self._record_friction,
                    resolve_friction=self._resolve_friction,
                )

        sidecar = Path(str(parameters["target_path"])) / ".adler"
        pointer = sidecar / "inbox.json"
        first_target = first_state_root.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        self.assertEqual(os.readlink(pointer), str(first_target))
        receipt_files = list(self.receipt_root.glob("*.json"))
        self.assertEqual(len(receipt_files), 1)
        interrupted_receipt = json.loads(receipt_files[0].read_text(encoding="utf-8"))
        self.assertEqual(interrupted_receipt["state"], "intent")
        self.assertEqual(interrupted_receipt["adler_sidecar_plan"]["target"], str(first_target))

        next_state_root = self.root / "adler-interrupted-state-b"
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(next_state_root)}):
            recovered = self._ensure(parameters, inspect_lease=live_lease)

        expected = next_state_root.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        self.assertEqual(recovered["result_state"], "CREATED")
        self.assertTrue(recovered["recovered_after_interruption"])
        self.assertEqual(recovered["adler_sidecar"]["state"], "configured")
        self.assertEqual(os.readlink(pointer), str(expected))

    def test_interrupted_recovery_denied_lifecycle_has_no_sidecar_effect(self) -> None:
        lane_id = "6" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(key="adler-recovery-denial", owner=owner)
        parameters.update(source_kind="work_lane", source_id=lane_id)

        def live_lease(key):
            return {
                "resource_key": key, "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        with patch.object(
            worktree_ensure, "_after_worktree_mutation",
            side_effect=SystemExit("simulated process loss"),
        ):
            with self.assertRaises(SystemExit):
                self._ensure(parameters, inspect_lease=live_lease)

        receipt_path = next(self.receipt_root.glob("*.json"))
        before = receipt_path.read_bytes()
        with patch.object(
            worktree_ensure, "_bind_checkout_lifecycle",
            side_effect=worktree_ensure.checkout_identity.CheckoutIdentityConflict("superseded"),
        ), patch.object(
            worktree_ensure, "_configure_adler_sidecar_pointer_with_live_lease",
        ) as sidecar:
            with self.assertRaisesRegex(worktree_ensure.checkout_identity.CheckoutIdentityConflict, "superseded"):
                self._ensure(parameters, inspect_lease=live_lease)
        sidecar.assert_not_called()
        self.assertFalse((Path(str(parameters["target_path"])) / ".adler").exists())
        self.assertEqual(receipt_path.read_bytes(), before)

    def test_interrupted_recovery_journals_plan_before_sidecar_mutation(self) -> None:
        lane_id = "5" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(
            key="adler-sidecar-double-interruption",
            branch="feat/adler-sidecar-double-interruption",
            target=self.worktree_root / "adler-sidecar-double-interruption",
            owner=owner,
        )
        parameters["source_kind"] = "work_lane"
        parameters["source_id"] = lane_id

        def live_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ), patch.object(
            worktree_ensure,
            "_after_worktree_mutation",
            side_effect=SystemExit("simulated first process loss"),
        ):
            with self.assertRaises(SystemExit):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    live_lease,
                    record_friction=self._record_friction,
                    resolve_friction=self._resolve_friction,
                )

        receipt_files = list(self.receipt_root.glob("*.json"))
        self.assertEqual(len(receipt_files), 1)
        initial_intent = json.loads(receipt_files[0].read_text(encoding="utf-8"))
        self.assertEqual(initial_intent["state"], "intent")
        self.assertNotIn("adler_sidecar_plan", initial_intent)

        first_state_root = self.root / "adler-recovery-state-a"
        configure = worktree_ensure._configure_adler_sidecar_pointer_with_live_lease

        def configure_then_interrupt(*args, **kwargs):
            result = configure(*args, **kwargs)
            self.assertEqual(result["state"], "configured")
            raise SystemExit("simulated second process loss")

        with patch.dict(
            os.environ,
            {
                "GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root),
                "GROSSER_ADLER_STATE_ROOT": str(first_state_root),
            },
        ), patch.object(
            worktree_ensure,
            "_configure_adler_sidecar_pointer_with_live_lease",
            side_effect=configure_then_interrupt,
        ):
            with self.assertRaises(SystemExit):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    live_lease,
                    record_friction=self._record_friction,
                    resolve_friction=self._resolve_friction,
                )

        pointer = Path(str(parameters["target_path"])) / ".adler" / "inbox.json"
        first_target = first_state_root.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        self.assertEqual(os.readlink(pointer), str(first_target))
        journaled_intent = json.loads(receipt_files[0].read_text(encoding="utf-8"))
        self.assertEqual(journaled_intent["state"], "intent")
        self.assertEqual(
            journaled_intent["adler_sidecar_plan"]["target"], str(first_target)
        )

        next_state_root = self.root / "adler-recovery-state-b"
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(next_state_root)}):
            recovered = self._ensure(parameters, inspect_lease=live_lease)

        expected = next_state_root.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        self.assertEqual(recovered["result_state"], "CREATED")
        self.assertTrue(recovered["recovered_after_interruption"])
        self.assertEqual(recovered["adler_sidecar"]["state"], "configured")
        self.assertEqual(os.readlink(pointer), str(expected))


    def test_successful_replay_with_expired_lease_does_not_mutate_adler_pointer(self) -> None:
        lane_id = "1" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(
            key="adler-sidecar-expired-replay",
            branch="feat/adler-sidecar-expired-replay",
            target=self.worktree_root / "adler-sidecar-expired-replay",
            owner=owner,
        )
        parameters["source_kind"] = "work_lane"
        parameters["source_id"] = lane_id
        state_root = self.root / "adler-expired-replay-state"

        def live_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        def expired_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) - 1,
            }

        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(state_root)}):
            created = self._ensure(parameters, inspect_lease=live_lease)
        sidecar = Path(str(parameters["target_path"])) / ".adler"
        pointer = sidecar / "inbox.json"
        first_target = os.readlink(pointer)

        next_state_root = self.root / "adler-expired-replay-state-next"
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(next_state_root)}):
            replayed = self._ensure(parameters, inspect_lease=expired_lease)

        self.assertTrue(replayed["replayed"])
        self.assertEqual(replayed["adler_sidecar"]["state"], "unavailable")
        self.assertFalse(replayed["adler_sidecar"]["blocking"])
        self.assertEqual(os.readlink(pointer), first_target)

    def test_interrupted_recovery_with_expired_lease_does_not_create_adler_sidecar(self) -> None:
        lane_id = "2" * 32
        owner = f"lane:{lane_id}"
        parameters = self._parameters(
            key="adler-sidecar-expired-recovery",
            branch="feat/adler-sidecar-expired-recovery",
            target=self.worktree_root / "adler-sidecar-expired-recovery",
            owner=owner,
        )
        parameters["source_kind"] = "work_lane"
        parameters["source_id"] = lane_id

        def live_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) + 3600,
            }

        with patch.dict(
            os.environ,
            {"GRABOWSKI_WORKTREE_ENSURE_RECEIPT_ROOT": str(self.receipt_root)},
        ), patch.object(
            worktree_ensure,
            "_after_worktree_mutation",
            side_effect=SystemExit("simulated process loss"),
        ):
            with self.assertRaises(SystemExit):
                worktree_ensure.ensure_worktree(
                    parameters,
                    grips._default_command_runner,
                    live_lease,
                    record_friction=self._record_friction,
                    resolve_friction=self._resolve_friction,
                )

        def expired_lease(resource_key: str) -> dict[str, object]:
            return {
                "resource_key": resource_key,
                "owner_id": owner,
                "expires_at_unix": int(time.time()) - 1,
            }

        recovered = self._ensure(parameters, inspect_lease=expired_lease)

        self.assertEqual(recovered["result_state"], "CREATED")
        self.assertTrue(recovered["recovered_after_interruption"])
        self.assertEqual(recovered["adler_sidecar"]["state"], "unavailable")
        self.assertFalse((Path(str(parameters["target_path"])) / ".adler").exists())

    def test_adler_foreign_entry_is_rejected_before_gitignore_write(self) -> None:
        lane_id = "3" * 32
        worktree = self.worktree_root / "foreign-entry-adler"
        worktree.mkdir()
        sidecar = worktree / ".adler"
        sidecar.mkdir(mode=0o700)
        foreign = sidecar / "foreign"
        foreign.write_text("keep", encoding="utf-8")
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "work_lane",
            "source_id": lane_id,
            "target_path": str(worktree),
        }

        result = worktree_ensure._configure_adler_sidecar_pointer(inputs)

        self.assertEqual(result["state"], "unavailable")
        self.assertFalse(result["blocking"])
        self.assertEqual(foreign.read_text(encoding="utf-8"), "keep")
        self.assertFalse((sidecar / ".gitignore").exists())
        self.assertFalse((sidecar / "inbox.json").exists())

    def test_relative_adler_state_root_produces_absolute_pointer(self) -> None:
        lane_id = "d" * 32
        worktree = self.worktree_root / "relative-adler-root"
        worktree.mkdir()
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "work_lane",
            "source_id": lane_id,
            "target_path": str(worktree),
        }
        configured = Path(os.path.relpath(self.root / "relative-adler-state"))
        expected = configured.resolve() / "worktree-inboxes" / f"{lane_id}.advice" / "adler.json"
        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(configured)}):
            result = worktree_ensure._configure_adler_sidecar_pointer(inputs)
        pointer = worktree / ".adler" / "inbox.json"
        self.assertEqual(result["state"], "configured")
        self.assertTrue(Path(os.readlink(pointer)).is_absolute())
        self.assertEqual(os.readlink(pointer), str(expected))

    def test_unresolvable_adler_state_root_is_nonblocking(self) -> None:
        lane_id = "e" * 32
        worktree = self.worktree_root / "unresolvable-adler-root"
        worktree.mkdir()
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "work_lane",
            "source_id": lane_id,
            "target_path": str(worktree),
        }
        loop_a = self.root / "adler-state-loop-a"
        loop_b = self.root / "adler-state-loop-b"
        loop_a.symlink_to(loop_b.name)
        loop_b.symlink_to(loop_a.name)

        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(loop_a)}):
            result = worktree_ensure._configure_adler_sidecar_pointer(inputs)

        self.assertEqual(result["state"], "unavailable")
        self.assertFalse(result["blocking"])
        self.assertEqual(result["absence_semantics"], "unknown_not_no_findings")
        self.assertFalse((worktree / ".adler").exists())

    def test_adler_symlink_is_rejected_before_child_writes(self) -> None:
        lane_id = "f" * 32
        worktree = self.worktree_root / "symlinked-adler"
        worktree.mkdir()
        foreign = self.root / "foreign-adler-target"
        foreign.mkdir(mode=0o700)
        (worktree / ".adler").symlink_to(foreign, target_is_directory=True)
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "work_lane",
            "source_id": lane_id,
            "target_path": str(worktree),
        }

        result = worktree_ensure._configure_adler_sidecar_pointer(inputs)

        self.assertEqual(result["state"], "unavailable")
        self.assertFalse(result["blocking"])
        self.assertTrue((worktree / ".adler").is_symlink())
        self.assertEqual(list(foreign.iterdir()), [])

    def test_replay_validates_static_sidecar_before_replacing_known_pointer(self) -> None:
        lane_id = "8" * 32
        worktree = self.worktree_root / "invalid-static-adler"
        worktree.mkdir()
        sidecar = worktree / ".adler"
        sidecar.mkdir(mode=0o700)
        gitignore = sidecar / ".gitignore"
        gitignore.write_bytes(b"foreign\n")
        gitignore.chmod(0o600)
        old_target = self.root / "old-known-inbox.json"
        pointer = sidecar / "inbox.json"
        pointer.symlink_to(old_target)
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "work_lane",
            "source_id": lane_id,
            "target_path": str(worktree),
        }
        previous = {
            "state": "configured",
            "lane_id": lane_id,
            "path": str(pointer),
            "target": str(old_target),
            "ownership": "grabowski_metadata_only",
            "absence_semantics": "unknown_not_no_findings",
        }
        next_state_root = self.root / "next-invalid-static-state"

        with patch.dict(os.environ, {"GROSSER_ADLER_STATE_ROOT": str(next_state_root)}):
            result = worktree_ensure._configure_adler_sidecar_pointer(
                inputs, previous_sidecar=previous
            )

        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(os.readlink(pointer), str(old_target))
        self.assertEqual(gitignore.read_bytes(), b"foreign\n")

    def test_replay_does_not_replace_unrecognized_pointer_target(self) -> None:
        lane_id = "9" * 32
        worktree = self.worktree_root / "foreign-adler-pointer"
        worktree.mkdir()
        sidecar = worktree / ".adler"
        sidecar.mkdir(mode=0o700)
        (sidecar / ".gitignore").write_bytes(b"*\n")
        (sidecar / ".gitignore").chmod(0o600)
        foreign_target = self.root / "foreign-inbox.json"
        pointer = sidecar / "inbox.json"
        pointer.symlink_to(foreign_target)
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "work_lane",
            "source_id": lane_id,
            "target_path": str(worktree),
        }
        previous = {
            "state": "configured",
            "lane_id": lane_id,
            "path": str(pointer),
            "target": str(self.root / "different-prior-inbox.json"),
            "ownership": "grabowski_metadata_only",
            "absence_semantics": "unknown_not_no_findings",
        }

        result = worktree_ensure._configure_adler_sidecar_pointer(
            inputs, previous_sidecar=previous
        )

        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(os.readlink(pointer), str(foreign_target))
        self.assertEqual((sidecar / ".gitignore").read_bytes(), b"*\n")

    def test_adler_pointer_problem_is_nonblocking_and_does_not_replace_foreign_metadata(self) -> None:
        lane_id = "b" * 32
        worktree = self.worktree_root / "existing"
        worktree.mkdir()
        sidecar = worktree / ".adler"
        sidecar.mkdir(mode=0o755)
        foreign = sidecar / "foreign"
        foreign.write_text("keep", encoding="utf-8")
        inputs = {
            "lease_owner_id": f"lane:{lane_id}",
            "source_kind": "work_lane",
            "source_id": lane_id,
            "target_path": str(worktree),
        }
        result = worktree_ensure._configure_adler_sidecar_pointer(inputs)
        self.assertEqual(result["state"], "unavailable")
        self.assertFalse(result["blocking"])
        self.assertEqual(foreign.read_text(encoding="utf-8"), "keep")
        self.assertFalse((sidecar / "inbox.json").exists())


if __name__ == "__main__":
    unittest.main()
