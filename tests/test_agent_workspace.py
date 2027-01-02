from __future__ import annotations

from contextlib import contextmanager
import hashlib
import inspect
import json
import os
import sqlite3
from pathlib import Path, PurePosixPath
import stat
import subprocess
import threading
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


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

import grabowski_agent_role as role
import grabowski_agent_sandbox as sandbox
import grabowski_agent_workspace as workspace
import grabowski_agent_writer as writer
import grabowski_command_identity as command_identity
import grabowski_friction as friction


def run(cwd: Path, *argv: str) -> str:
    return subprocess.check_output(list(argv), cwd=cwd, text=True).strip()


def binding_evidence(kind: str, identifier: str) -> dict:
    return {
        "source": "test",
        "kind": kind,
        "id": identifier,
        "evidence_sha256": "e" * 64,
    }


def complete_route_evidence() -> dict:
    facts = {
        "task_kind": "code",
        "changed_file_estimate": 7,
        "expected_duration_minutes": 120,
        "novelty": "high",
        "risk_flags": ["concurrency", "schema"],
        "connector_instability": True,
        "concurrent_external_activity": True,
        "parallelization_candidate": False,
        "decision_fork": False,
        "architecture_hypotheses": 1,
        "user_requested_external": True,
        "available_external_agents": ["claude"],
    }
    decision = workspace._route_decision(facts)
    recommendation = {
        "schema_version": 2,
        "route_policy_version": decision["route_policy_version"],
        "risk_tier": decision["risk_tier"],
        "score": decision["score"],
        "execution_mode": decision["execution_mode"],
        "input_facts": facts,
        "external_candidates": decision["external_candidates"],
        "parallel_writer_pilot": decision["parallel_writer_pilot"],
    }
    return {
        "schema_version": 2,
        "route_policy_version": decision["route_policy_version"],
        "risk_tier": decision["risk_tier"],
        "parallel_writer_pilot": decision["parallel_writer_pilot"],
        "recommendation_id": workspace._sha256_json(recommendation),
        "score": recommendation["score"],
        "recommended_route": recommendation["execution_mode"],
        "actual_route": "workspace_with_contrast",
        "input_facts": facts,
        "external_candidates": recommendation["external_candidates"],
        "deviation_reason": "explicit advisory contrast workspace requested after direct operator planning",
    }


def legacy_route_evidence_v21() -> dict:
    facts = {
        "task_kind": "code",
        "changed_file_estimate": 7,
        "expected_duration_minutes": 120,
        "novelty": "high",
        "risk_flags": ["concurrency", "schema"],
        "connector_instability": True,
        "concurrent_external_activity": True,
        "parallelization_candidate": False,
        "decision_fork": False,
        "architecture_hypotheses": 1,
        "user_requested_external": False,
        "available_external_agents": [],
    }
    decision = workspace._route_decision_for_policy(
        facts, workspace.LEGACY_ROUTE_POLICY_VERSION_V21
    )
    recommendation = {
        "schema_version": 2,
        "route_policy_version": decision["route_policy_version"],
        "risk_tier": decision["risk_tier"],
        "score": decision["score"],
        "execution_mode": decision["execution_mode"],
        "input_facts": facts,
        "external_candidates": decision["external_candidates"],
        "parallel_writer_pilot": decision["parallel_writer_pilot"],
    }
    return {
        "schema_version": 2,
        "route_policy_version": decision["route_policy_version"],
        "risk_tier": decision["risk_tier"],
        "parallel_writer_pilot": decision["parallel_writer_pilot"],
        "recommendation_id": workspace._sha256_json(recommendation),
        "score": decision["score"],
        "recommended_route": decision["execution_mode"],
        "actual_route": decision["execution_mode"],
        "input_facts": facts,
        "external_candidates": decision["external_candidates"],
        "deviation_reason": None,
    }


def signed_receipt(payload: dict) -> dict:
    result = dict(payload)
    result["receipt_sha256"] = workspace._sha256_json(result)
    return result


def persist_collection(manifest: dict, payload: dict) -> dict:
    result = dict(payload)
    result["tests"] = {
        "status": "passed",
        "receipt_sha256": "a" * 64,
        "returncode": 0,
        **(result.get("tests") if isinstance(result.get("tests"), dict) else {}),
    }
    result["review"] = {
        "status": "passed",
        "returncode": 0,
        "verdict": "PASS",
        "findings": [],
        "receipt_sha256": "b" * 64,
        **(result.get("review") if isinstance(result.get("review"), dict) else {}),
    }
    result["state"] = "complete"
    result["result_sha256"] = workspace._collection_result_sha256(result)
    manifest["collection"] = result
    workspace._write_manifest(manifest)
    workspace._atomic_json(
        workspace._workspace_dir(manifest["workspace_id"]) / "collection-receipt.json",
        result,
    )
    return result


def signed_role_receipt(
    role_name: str,
    manifest: dict,
    snapshot: dict,
    **overrides,
) -> dict:
    payload = {
        "role": role_name,
        "expected_head": snapshot["writer_head"],
        "expected_base_head": manifest["expected_base_head"],
        "expected_diff_sha256": snapshot["diff_sha256"],
        "expected_dirty": snapshot["dirty"],
        "head_before": snapshot["writer_head"],
        "head_after": snapshot["writer_head"],
        "diff_after": snapshot["diff_sha256"],
        "worktree_dirty_after": snapshot["dirty"],
        "argv_sha256": workspace._sha256_json(manifest["commands"][role_name]),
        "sandbox": "bubblewrap-minimal-root-read-only-worktree-v1",
        "returncode": 0,
    }
    if role_name == "review":
        payload.update({"verdict": "PASS", "findings": []})
    payload.update(overrides)
    return signed_receipt(payload)


def passing_toolchain_preflight(manifest: dict, role_name: str, command: list[str]) -> dict:
    del manifest
    return {
        "role": role_name,
        "command_sha256": workspace._sha256_json(command),
        "checked_at": "test",
        "sandbox": role.SANDBOX_LABEL,
        "executable": command[0],
        "resolved_executable": command[0],
        "declared_python_module": role.declared_python_module(command),
        "environment": {"environment_sha256": "e" * 64},
        "passed": True,
        "missing_executable": False,
        "missing_python_module": False,
        "probe_error": None,
        "probe_returncode": 0,
        "failure_classification": "passed",
    }


def missing_module_preflight(manifest: dict, role_name: str, command: list[str]) -> dict:
    result = passing_toolchain_preflight(manifest, role_name, command)
    result.update(
        {
            "passed": False,
            "missing_python_module": True,
            "failure_classification": "environment_toolchain_failure",
        }
    )
    return result


class GitFixture:
    def __init__(self, root: Path) -> None:
        self.repo = root / "repo"
        self.writer = root / "writer"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-b", "main"], cwd=self.repo, check=True, stdout=subprocess.PIPE)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.repo, check=True)
        (self.repo / "src").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
        (self.repo / "tests" / "test_app.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-m", "base"], cwd=self.repo, check=True, stdout=subprocess.PIPE)
        self.base = run(self.repo, "git", "rev-parse", "HEAD")

    def add_writer(self, branch: str = "feat/writer") -> None:
        subprocess.run(
            ["git", "worktree", "add", "-b", branch, str(self.writer), self.base],
            cwd=self.repo,
            check=True,
            stdout=subprocess.PIPE,
        )

    def commit_writer(self, path: str = "src/app.py", content: str = "value = 2\n") -> str:
        target = self.writer / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", path], cwd=self.writer, check=True)
        subprocess.run(["git", "commit", "-m", "writer"], cwd=self.writer, check=True, stdout=subprocess.PIPE)
        return run(self.writer, "git", "rev-parse", "HEAD")

    def publish_remote_head(self, head: str, branch: str) -> None:
        """Expose head on a local remote-tracking ref (cleanup precondition)."""
        origin = self.repo.parent / "origin.git"
        if not origin.exists():
            subprocess.run(
                ["git", "init", "--bare", str(origin)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            subprocess.run(
                ["git", "remote", "add", "origin", str(origin)],
                cwd=self.repo,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        subprocess.run(
            ["git", "update-ref", f"refs/remotes/origin/{branch}", head],
            cwd=self.repo,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )


class AgentWorkspaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.git = GitFixture(self.root)
        self.state = self.root / "state"
        self.state.mkdir()
        os.chmod(self.state, 0o700)
        self.shadow_cohort_root = self.root / "routing-shadow-cohort"
        self.shadow_cohort_env_patch = mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_ROUTING_SHADOW_COHORT_ROOT": str(self.shadow_cohort_root),
                "GRABOWSKI_ROUTING_SHADOW_CASE_ORIGIN": "test",
            },
        )
        self.shadow_cohort_env_patch.start()
        self.addCleanup(self.shadow_cohort_env_patch.stop)
        self.audit_log_patch = mock.patch.object(
            workspace.operator.base, "AUDIT_LOG", self.state / "write-audit.jsonl"
        )
        self.audit_log_patch.start()
        self.addCleanup(self.audit_log_patch.stop)
        self.outcome_log_patch = mock.patch.object(
            friction, "EXECUTION_OUTCOME_LOG", self.state / "execution-outcomes.jsonl"
        )
        self.outcome_log_patch.start()
        self.addCleanup(self.outcome_log_patch.stop)
        self.outcome_audit_patch = mock.patch.object(
            friction.base, "_append_audit", return_value=None
        )
        self.outcome_audit_patch.start()
        self.addCleanup(self.outcome_audit_patch.stop)
        self.checkout_state = self.root / "checkout-state"
        self.lane_state = self.root / "work-lanes"
        self.checkout_patches = [
            mock.patch.object(
                workspace.checkouts,
                "CHECKOUT_DB",
                self.checkout_state / "checkouts.sqlite3",
            ),
            mock.patch.object(
                workspace.checkouts,
                "CHECKOUT_LOCK",
                self.checkout_state / "checkouts.lock",
            ),
            mock.patch.object(
                workspace.checkouts,
                "ARCHIVE_ROOT",
                self.checkout_state / "archives",
            ),
            mock.patch.object(
                workspace.checkouts.resources,
                "RESOURCE_DB",
                self.checkout_state / "resources.sqlite3",
            ),
            mock.patch.object(
                workspace.checkouts.tasks,
                "TASK_DB",
                self.checkout_state / "tasks.sqlite3",
            ),
        ]
        for checkout_patch in self.checkout_patches:
            checkout_patch.start()
            self.addCleanup(checkout_patch.stop)
        self.root_patch = mock.patch.object(workspace, "WORKSPACE_ROOT", self.state)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.lane_root_patch = mock.patch.object(
            workspace.work_acquire, "_state_root", return_value=self.lane_state
        )
        self.lane_root_patch.start()
        self.addCleanup(self.lane_root_patch.stop)
        self.preflight_cache = self.root / "preflight-cache"
        self.cache_patch = mock.patch.object(
            workspace, "ROLE_PREFLIGHT_CACHE_ROOT", self.preflight_cache
        )
        self.cache_patch.start()
        self.addCleanup(self.cache_patch.stop)
        self.real_role_toolchain_preflight = workspace._role_toolchain_preflight
        self.preflight_patch = mock.patch.object(
            workspace,
            "_role_toolchain_preflight",
            side_effect=passing_toolchain_preflight,
        )
        self.preflight_patch.start()
        self.addCleanup(self.preflight_patch.stop)
        self.renew_patch = mock.patch.object(
            workspace.resources,
            "renew_resources",
            return_value={"expires_at_unix": 4102444800, "leases": []},
        )
        self.renew_patch.start()
        self.addCleanup(self.renew_patch.stop)
        self.addCleanup(self.temp.cleanup)

    def test_route_risk_flags_match_canonical_router_vocabulary(self) -> None:
        self.assertEqual(
            workspace.ROUTE_RISK_FLAGS,
            workspace.coding_agent_router.CANONICAL_ROUTING_RISK_FLAGS,
        )
        facts = complete_route_evidence()["input_facts"]
        facts["risk_flags"] = sorted(
            workspace.coding_agent_router.CANONICAL_ROUTING_RISK_FLAGS
        )

        normalized = workspace._normalize_route_input_facts(
            facts, schema_version=2
        )

        self.assertEqual(normalized["risk_flags"], facts["risk_flags"])

    def test_route_replay_keeps_new_high_risk_flags_contrast_eligible(self) -> None:
        for risk_flag in ("security-sensitive", "high-risk"):
            with self.subTest(risk_flag=risk_flag):
                facts = {
                    "task_kind": "code",
                    "changed_file_estimate": 1,
                    "expected_duration_minutes": 15,
                    "novelty": "low",
                    "risk_flags": [risk_flag],
                    "connector_instability": False,
                    "concurrent_external_activity": False,
                    "parallelization_candidate": False,
                    "decision_fork": False,
                    "architecture_hypotheses": 1,
                    "user_requested_external": True,
                    "available_external_agents": ["claude"],
                }

                decision = workspace._route_decision_v2(facts)

                self.assertEqual(decision["risk_tier"], "R3")
                self.assertTrue(decision["design_space"])
                self.assertTrue(decision["contrast_eligible"])
                self.assertEqual(
                    decision["external_candidates"],
                    [
                        {
                            "provider": "claude",
                            "mode": "contrast",
                            "timing": "after_direct_operator_plan_or_candidate",
                        }
                    ],
                )

    def manifest(self, *, with_writer: bool = True) -> dict:
        if with_writer and not self.git.writer.exists():
            self.git.add_writer()
        identifier, session = workspace._workspace_identity(
            "thread_focus", "thread-1", self.git.repo, self.git.base
        )
        directory = self.state / identifier
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        value = {
            "schema_version": 1,
            "creation_state": "ready",
            "workspace_id": identifier,
            "session_name": session,
            "binding": {"kind": "thread_focus", "id": "thread-1"},
            "repository": str(self.git.repo),
            "expected_base_head": self.git.base,
            "writer_branch": "feat/writer",
            "writer_worktree": str(self.git.writer),
            "scope": {"allowed_paths": ["src"], "forbidden_paths": ["secrets"]},
            "commands": {
                "writer": ["python3", "writer.py"],
                "tests": ["python3", "-c", "print('ok')"],
                "review": ["python3", "-c", "print('{\"verdict\":\"PASS\",\"findings\":[]}')"],
            },
            "roles": {
                "captain": {"access": "integrator_control", "merge_authority": False},
                "writer": {"access": "write_worktree", "merge_authority": False},
                "tests": {"access": "read_only", "merge_authority": False},
                "review": {"access": "read_only", "merge_authority": False},
            },
            "resources": {
                "owner_id": f"agent-workspace:{identifier}",
                "lease_keys": [f"service:agent-workspace-{identifier}"],
                "runtime_seconds": 600,
                "memory_max_bytes": None,
                "task_host": workspace.AGENT_WORKSPACE_TASK_HOST,
            },
            "tasks": {"writer": "writer-task", "tests": None, "review": None},
            "task_start_intents": {},
            "pane_ids": {"captain": "%1", "writer": "%2", "tests": "%3", "review": "%4"},
            "collection": None,
            "close_receipt": None,
        }
        workspace._atomic_json(directory / "manifest.json", value)
        workspace._atomic_json(
            directory / "writer-receipt.json",
            signed_receipt(
                {
                    "role": "writer",
                    "expected_base_head": self.git.base,
                    "expected_branch": "feat/writer",
                    "allowed_paths": ["src"],
                    "allowed_paths_sha256": workspace._sha256_json(["src"]),
                    "command_sha256": workspace._sha256_json(value["commands"]["writer"]),
                    "head_before": self.git.base,
                    "branch_before": "feat/writer",
                    "head_after": self.git.base,
                    "branch_after": "feat/writer",
                    "sandbox": "bubblewrap-minimal-root-bounded-writable-paths-v1",
                    "git_common_dir_mode": "read_only",
                    "returncode": 0,
                }
            ),
        )
        return value

    def lane_receipt(
        self,
        *,
        source_kind: str = "thread_focus",
        source_id: str = "thread-1",
        write_paths: list[str] | None = None,
        scoped_writer_argv: list[str] | None = None,
        writer_job: dict | None = None,
        lifecycle_expires_at_unix: int | None = None,
        idempotency_key: str = "test-lane-backed-workspace",
    ) -> dict:
        if not self.git.writer.exists():
            self.git.add_writer()
        normalized = workspace.work_acquire._normalize(
            {
                "controller_actor": "controller:test",
                "scoped_writer_actor": "agent:test-writer",
                "source_kind": source_kind,
                "source_id": source_id,
                "repo": str(self.git.repo),
                "target_path": str(self.git.writer),
                "branch": "feat/writer",
                "base_head": self.git.base,
                "purpose": "test lane-backed workspace",
                "artifact_class": "implementation-worktree",
                "retention_until_unix": int(time.time()) + 3600,
                "ttl_seconds": 3600,
                "idempotency_key": idempotency_key,
                "write_paths": write_paths or ["src"],
                "scoped_writer_argv": scoped_writer_argv,
            }
        )
        normalized.pop("_scoped_writer_argv", None)
        lane_id = normalized["lane_id"]
        owner_id = normalized["lease_owner_id"]
        workspace.resources.acquire_resources(
            owner_id,
            normalized["resource_keys"],
            purpose=normalized["purpose"],
            ttl_seconds=3600,
            metadata={"lane_id": lane_id},
        )
        lifecycle_source = workspace.work_acquire._lifecycle_source(normalized)
        lifecycle_manifest = {
            "workspace_id": "gaw-test-lane-binding",
            "binding": dict(lifecycle_source),
            "repository": str(self.git.repo),
            "writer_worktree": str(self.git.writer),
            "writer_branch": "feat/writer",
            "expected_base_head": self.git.base,
            "resources": {
                "owner_id": owner_id,
                "runtime_seconds": 600,
            },
        }
        lifecycle = workspace._bind_writer_checkout_lifecycle(lifecycle_manifest)
        if lifecycle_expires_at_unix is not None:
            lifecycle["expires_at_unix"] = lifecycle_expires_at_unix
        scope_identity = {
            "branch": "feat/writer",
            "target_path": str(self.git.writer),
        }
        isolation = {
            "schema_version": 1,
            "kind": "grabowski.repository_work_isolation_evidence",
            "scope_identity": scope_identity,
            "nonconflict_verified": True,
            "signals": [
                {
                    "code": "unrelated-dirty-worktree",
                    "path": str(self.root / "unrelated"),
                }
            ],
        }
        isolation["evidence_sha256"] = workspace.work_admission._digest(isolation)
        admission = {
            "schema_version": 1,
            "kind": "grabowski.repository_work_admission",
            "decision": "isolate_and_execute",
            "scope_mode": "exact_checkout",
            "blockers": [],
            "blocker_codes": [],
            "owner_id": owner_id,
            "repository": str(self.git.repo),
            "branch": "feat/writer",
            "target_path": str(self.git.writer),
            "scope_identity": scope_identity,
            "isolation_evidence": isolation,
        }
        admission["assessment_sha256"] = workspace.work_admission._digest(admission)
        post_state = {
            "repo": str(self.git.repo),
            "target_path": str(self.git.writer),
            "requested_head": self.git.base,
            "requested_branch": "feat/writer",
            "actual_head": self.git.base,
            "actual_branch": "feat/writer",
            "target_registered": True,
            "target_path_exists": True,
            "matches_requested_state": True,
        }
        authority = {
            "controller": normalized["controller"],
            "scoped_writer": normalized["scoped_writer"],
            "source": normalized["source"],
            "lifecycle_source": normalized["source"],
            "writer_effects": ["implement", "test", "commit", "push"],
            "controller_only_effects": ["merge", "deployment", "closeout"],
            "single_writer_scope": "overlapping-resource-lane",
        }
        record = {
            "kind": workspace.work_acquire.LANE_KIND,
            "schema_version": workspace.work_acquire.SCHEMA_VERSION,
            "lane_id": lane_id,
            "state": "ready",
            "decision": "ISOLATE_AND_EXECUTE",
            "inputs": normalized,
            "inputs_sha256": workspace.work_acquire._sha(normalized),
            "authority": {**authority, "lifecycle_source": lifecycle_source},
            "lifecycle_source": lifecycle_source,
            "worktree_receipt": {
                "result_state": "CREATED",
                "post_state": post_state,
                "work_admission": admission,
                "lifecycle": lifecycle,
            },
            **({"writer_job": writer_job} if writer_job is not None else {}),
        }
        with workspace.work_acquire._lane_lock(lane_id) as path:
            return workspace.work_acquire._write_state(path, record)

    def test_lane_receipt_uses_exact_work_acquire_lifecycle_source(self) -> None:
        lane = self.lane_receipt(
            source_kind="direct-user",
            source_id="direct-user-test",
            idempotency_key="direct-user-lifecycle-source",
        )
        lifecycle = lane["worktree_receipt"]["lifecycle"]
        expected = {"kind": "work_lane", "id": lane["lane_id"]}
        self.assertEqual(lifecycle["source"], expected)
        self.assertEqual(lane["lifecycle_source"], expected)
        self.assertEqual(lane["authority"]["lifecycle_source"], expected)

    def lane_manifest(self, lane: dict) -> dict:
        manifest = self.manifest()
        legacy_directory = self.state / manifest["workspace_id"]
        plan = workspace._normalize_create(
            binding_kind="thread_focus",
            binding_id="thread-1",
            repository=str(self.git.repo),
            expected_base_head=self.git.base,
            writer_branch="feat/writer",
            writer_worktree=str(self.git.writer),
            allowed_paths=["src"],
            forbidden_paths=["secrets"],
            writer_argv=manifest["commands"]["writer"],
            test_argv=manifest["commands"]["tests"],
            review_argv=manifest["commands"]["review"],
            runtime_seconds=600,
            memory_max_bytes=None,
            runner=workspace._run,
            lane_id=lane["lane_id"],
            expected_lane_receipt_sha256=lane["receipt_sha256"],
        )
        for field in workspace.PLAN_FIELDS:
            manifest[field] = plan[field]
        manifest["checkout_lifecycle"] = dict(
            plan["resources"]["lane_binding"]["checkout_lifecycle"]
        )
        legacy_directory.rename(self.state / manifest["workspace_id"])
        workspace._write_manifest(manifest)
        return manifest

    def terminalize_lane_no_change(
        self,
        lane: dict,
        manifest: dict,
        *,
        expected_receipt_sha256: str | None = None,
        release_resources: bool = True,
    ) -> dict:
        observation = workspace.work_acquire.lane_closeout.LaneCloseoutObservation(
            lane_id=lane["lane_id"],
            repository=str(self.git.repo),
            workspace=str(self.git.writer),
            branch="feat/writer",
            base_revision=self.git.base,
            writer_state="completed",
            task_active=False,
            process_active=False,
            lease_active=True,
            git_dirty=False,
            head_sha=self.git.base,
            ahead_commits=0,
            no_change_proven=True,
        )
        assessment = workspace.work_acquire.lane_closeout.assess(observation)
        lifecycle = lane["worktree_receipt"]["lifecycle"]
        completed = workspace.checkouts._mark_checkout_completed_retained(
            checkout_key=str(lifecycle["checkout_key"]),
            owner_id=f"lane:{lane['lane_id']}",
            expected_head=self.git.base,
            expected_branch="feat/writer",
        )
        self.assertEqual(completed["phase"], "completed_retained")
        terminal_physical_identity = (
            workspace.physical_checkout.capture_physical_checkout_identity(
                self.git.writer
            )
        )
        with workspace.work_acquire._lane_lock(lane["lane_id"]) as path:
            current = workspace.work_acquire._read_state(path)
            self.assertIsInstance(current, dict)
            current["terminal_closeout"] = {
                "schema_version": 1,
                "kind": "grabowski.work_lane_terminal_closeout",
                "closeout_state": assessment["closeout_state"],
                "assessment_sha256": assessment["assessment_sha256"],
                "expected_receipt_sha256": (
                    expected_receipt_sha256 or lane["receipt_sha256"]
                ),
                "assessment": assessment,
                "checkout_physical_identity": terminal_physical_identity,
            }
            terminal = workspace.work_acquire._write_state(path, current)
        if release_resources:
            workspace.resources.release_resources(
                f"lane:{lane['lane_id']}", lane["inputs"]["resource_keys"]
            )
        return terminal

    def closed_lane_candidate_fixture(self) -> tuple[dict, dict, dict, dict, dict]:
        lane = self.lane_receipt(idempotency_key="p3-candidate-adoption")
        manifest = self.lane_manifest(lane)
        (self.git.writer / "src" / "app.py").write_text(
            "adopted = True\n", encoding="utf-8"
        )
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(
            manifest, snapshot, workspace._run
        )
        writer_receipt = workspace._role_receipt(manifest, "writer")
        self.assertIsInstance(writer_receipt, dict)
        candidate, candidate_reference = workspace._persist_candidate_evidence(
            manifest, snapshot, writer_result, writer_receipt
        )
        tests_receipt = signed_role_receipt("tests", manifest, snapshot)
        review_receipt = signed_role_receipt("review", manifest, snapshot)
        verification_receipts, verification_summary, verification_references = (
            workspace._persist_verification_evidence(
                manifest,
                candidate,
                test_receipt=tests_receipt,
                review_receipt=review_receipt,
            )
        )
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(
            manifest,
            {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
                "dirty": snapshot["dirty"],
                "changed_paths": snapshot["changed_paths"],
                "scope_violations": snapshot["scope_violations"],
                "writer_final_attempt": 1,
                "writer_receipt_sha256": writer_receipt["receipt_sha256"],
                "writer_result": writer_result,
                "candidate_id": candidate["candidate_id"],
                "candidate_manifest": candidate,
                "candidate_receipt": candidate_reference,
                "verification_receipts": verification_receipts,
                "verification_references": verification_references,
                "verification_summary": verification_summary,
            },
        )
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            closed = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"],
                snapshot["writer_head"],
                snapshot["diff_sha256"],
                collection["result_sha256"],
            )
        self.assertEqual(closed["close_receipt"]["state"], "complete")
        self.assertTrue(closed["close_receipt"]["lane_resources_preserved"])
        return lane, workspace._manifest(manifest["workspace_id"]), collection, candidate, closed


    def normalize_lane(self, lane: dict, *, runtime_seconds: int = 600) -> dict:
        return workspace._normalize_create(
            binding_kind="thread_focus",
            binding_id="thread-1",
            repository=str(self.git.repo),
            expected_base_head=self.git.base,
            writer_branch="feat/writer",
            writer_worktree=str(self.git.writer),
            allowed_paths=["src"],
            forbidden_paths=["secrets"],
            writer_argv=["true"],
            test_argv=["true"],
            review_argv=["true"],
            runtime_seconds=runtime_seconds,
            memory_max_bytes=None,
            runner=workspace._run,
            lane_id=lane["lane_id"],
            expected_lane_receipt_sha256=lane["receipt_sha256"],
        )

    def test_deterministic_session_name_changes_with_binding(self) -> None:
        first = workspace._workspace_identity("thread_focus", "thread-1", self.git.repo, self.git.base)
        second = workspace._workspace_identity("thread_focus", "thread-1", self.git.repo, self.git.base)
        other = workspace._workspace_identity("thread_focus", "thread-2", self.git.repo, self.git.base)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        self.assertRegex(first[0], workspace.WORKSPACE_ID_RE)

    def test_lane_backed_candidate_manifest_binds_exact_lane_id(self) -> None:
        lane = self.lane_receipt()
        manifest = self.lane_manifest(lane)
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        writer_receipt = workspace._role_receipt(manifest, "writer")
        self.assertIsInstance(writer_receipt, dict)
        candidate, reference = workspace._persist_candidate_evidence(
            manifest, snapshot, writer_result, writer_receipt
        )
        self.assertEqual(candidate["lane_id"], lane["lane_id"])
        self.assertEqual(reference["candidate_id"], candidate["candidate_id"])
        self.assertEqual(
            workspace.candidate_verification.read_immutable_receipt(
                Path(reference["path"]),
                validator=workspace.candidate_verification.validate_candidate_manifest,
            ),
            candidate,
        )

    def test_lane_candidate_adoption_rejects_valid_immutable_candidate_drift(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        drifted = workspace.candidate_verification.build_candidate_manifest(
            workspace_id=candidate["workspace_id"],
            round_number=candidate["round"],
            base_head=candidate["base_head"],
            patch_sha256=candidate["patch_sha256"],
            untracked_manifest_sha256=candidate["untracked_manifest_sha256"],
            scope_evidence_sha256="f" * 64,
            resulting_tree_sha256=candidate["resulting_tree_sha256"],
            writer_evidence_sha256=candidate["writer_evidence_sha256"],
            lane_id=candidate["lane_id"],
        )
        candidate_path = workspace._candidate_receipt_paths(manifest)["candidate"]
        candidate_path.write_text(
            workspace.candidate_verification.canonical_json(drifted) + "\n",
            encoding="utf-8",
        )
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "immutable Candidate receipt",
            ),
        ):
            workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )

    def test_lane_candidate_adoption_rejects_missing_immutable_verification_receipt(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        tests_reference = collection["verification_references"]["tests"]
        Path(tests_reference["path"]).unlink()
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "candidate verification evidence is invalid",
            ),
        ):
            workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )

    def test_lane_candidate_adoption_materializes_exact_commit_and_is_idempotent(self) -> None:
        lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            first = workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(first["state"], "adopted")
        self.assertFalse(first["replayed"])
        self.assertFalse(first["reconciled"])
        self.assertTrue(first["lane_closeout_ready"])
        self.assertEqual(
            first["lane_closeout_evidence"]["closeout_state"],
            "candidate_adopted",
        )
        self.assertEqual(first["lane_closeout_evidence"]["lane_id"], lane["lane_id"])
        commit_sha = first["adoption_receipt"]["resulting_commit_sha"]
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), commit_sha)
        self.assertEqual(
            run(self.git.writer, "git", "rev-parse", "HEAD^"), self.git.base
        )
        self.assertEqual(
            run(self.git.writer, "git", "rev-parse", "HEAD^{tree}"),
            first["adoption_receipt"]["resulting_git_tree_sha"],
        )
        self.assertEqual(
            subprocess.check_output(
                ["git", "status", "--porcelain=v1", "--untracked-files=all"],
                cwd=self.git.writer,
                text=True,
            ),
            "",
        )
        intent_path = workspace._adoption_receipt_paths(manifest)["intent"]
        receipt_path = workspace._adoption_receipt_paths(manifest)["receipt"]
        self.assertEqual(stat.S_IMODE(intent_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(receipt_path.stat().st_mode), 0o600)
        before = commit_sha
        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            second = workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(second["state"], "adopted")
        self.assertTrue(second["replayed"])
        self.assertEqual(
            second["adoption_receipt"]["receipt_sha256"],
            first["adoption_receipt"]["receipt_sha256"],
        )
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), before)

    def test_lane_candidate_adoption_replay_blocks_after_live_branch_drift(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            first = workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(first["state"], "adopted")
        run(self.git.writer, "git", "reset", "--hard", self.git.base)
        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            replay = workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(replay["state"], "adoption_readback_drifted")
        self.assertTrue(replay["replayed"])
        self.assertFalse(replay["lane_closeout_ready"])
        self.assertTrue(replay["reconcile_required"])
        self.assertEqual(replay["observed_head"], self.git.base)
        self.assertEqual(replay["receipt_status"], "blocked")

    def test_lane_candidate_adoption_requires_closed_workspace_before_branch_effect(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        close_path = workspace._workspace_dir(manifest["workspace_id"]) / "close-receipt.json"
        close_path.unlink()
        manifest["close_receipt"] = None
        workspace._write_manifest(manifest)
        before = run(self.git.writer, "git", "rev-parse", "HEAD")
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError, "requires a valid closed workspace receipt"
            ),
        ):
            workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), before)
        self.assertFalse(workspace._adoption_receipt_paths(manifest)["intent"].exists())

    def test_lane_candidate_adoption_restores_index_after_intent_write_failure(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        before_head = run(self.git.writer, "git", "rev-parse", "HEAD")
        before_snapshot = workspace._git_snapshot(manifest, workspace._run)
        paths = workspace._adoption_receipt_paths(manifest)
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.candidate_adoption,
                "persist_adoption_intent",
                side_effect=workspace.candidate_adoption.CandidateAdoptionError(
                    "simulated intent failure"
                ),
            ),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError, "intent could not be persisted"
            ),
        ):
            workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), before_head)
        self.assertEqual(
            subprocess.run(
                ["git", "diff", "--cached", "--quiet", "--exit-code"],
                cwd=self.git.writer,
                check=False,
            ).returncode,
            0,
        )
        after_snapshot = workspace._git_snapshot(manifest, workspace._run)
        self.assertEqual(after_snapshot["diff_sha256"], before_snapshot["diff_sha256"])
        self.assertEqual(after_snapshot["changed_paths"], before_snapshot["changed_paths"])
        self.assertTrue(after_snapshot["dirty"])
        self.assertFalse(paths["intent"].exists())
        self.assertFalse(paths["receipt"].exists())
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            retry = workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(retry["state"], "adopted")
        self.assertFalse(retry["replayed"])
        self.assertTrue(paths["intent"].is_file())
        self.assertTrue(paths["receipt"].is_file())

    def test_lane_candidate_adoption_reconciles_commit_after_receipt_write_failure(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(
                workspace.candidate_adoption,
                "persist_adoption_receipt",
                side_effect=workspace.candidate_adoption.CandidateAdoptionError(
                    "simulated receipt failure"
                ),
            ),
        ):
            first = workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(first["state"], "adoption_outcome_unknown")
        persisted = workspace._manifest(manifest["workspace_id"])
        intent = persisted["adoption_intent"]
        self.assertEqual(
            run(self.git.writer, "git", "rev-parse", "HEAD"),
            intent["expected_commit_sha"],
        )
        self.assertFalse(
            workspace._adoption_receipt_paths(manifest)["receipt"].exists()
        )
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            reconciled = workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(reconciled["state"], "adopted")
        self.assertTrue(reconciled["reconciled"])
        self.assertFalse(reconciled["replayed"])
        self.assertEqual(
            reconciled["adoption_receipt"]["resulting_commit_sha"],
            intent["expected_commit_sha"],
        )


    def test_lane_candidate_staging_does_not_execute_late_clean_filter(self) -> None:
        """A post-freeze repository clean filter must not execute during adoption."""
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        marker = self.root / "executed-clean-filter"
        attr_raw = run(self.git.writer, "git", "rev-parse", "--git-path", "info/attributes")
        attributes = Path(attr_raw)
        if not attributes.is_absolute():
            attributes = self.git.writer / attributes
        attributes.parent.mkdir(parents=True, exist_ok=True)
        attributes.write_text("src/app.py filter=adoption_probe\n", encoding="utf-8")
        subprocess.run(
            ["git", "config", "--local", "filter.adoption_probe.clean",
             f"sh -c 'touch {marker}; cat'"],
            cwd=self.git.writer, check=True, capture_output=True,
        )
        self.assertEqual(
            run(self.git.writer, "git", "check-attr", "filter", "--", "src/app.py"),
            "src/app.py: filter: adoption_probe",
        )
        tree = workspace._stage_candidate_for_adoption(
            manifest, collection, candidate,
            expected_worktree_sha256=workspace._adoption_worktree_raw_fingerprint(
                self.git.writer, collection["changed_paths"]
            ),
        )
        self.assertEqual(
            tree, workspace._candidate_patch_tree_sha(manifest, collection, candidate),
            "candidate index must still match the frozen patch tree",
        )
        self.assertFalse(
            marker.exists(), "candidate adoption executed an untrusted Git clean filter",
        )

    def test_candidate_snapshot_does_not_execute_post_freeze_clean_filter(self) -> None:
        """Git snapshot must not launch a mutable repository clean filter."""
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        marker = self.root / "executed-snapshot-clean-filter"
        attr_raw = run(self.git.writer, "git", "rev-parse", "--git-path", "info/attributes")
        attributes = Path(attr_raw)
        if not attributes.is_absolute():
            attributes = self.git.writer / attributes
        attributes.parent.mkdir(parents=True, exist_ok=True)
        attributes.write_text("src/app.py filter=adoption_probe\n", encoding="utf-8")
        subprocess.run(
            ["git", "config", "--local", "filter.adoption_probe.clean",
             f"sh -c 'touch {marker}; cat'"],
            cwd=self.git.writer, check=True, capture_output=True,
        )
        self.assertEqual(
            run(self.git.writer, "git", "check-attr", "filter", "--", "src/app.py"),
            "src/app.py: filter: adoption_probe",
        )
        snapshot = workspace._adoption_candidate_snapshot(manifest, collection, candidate)
        self.assertEqual(snapshot["diff_sha256"], collection["diff_sha256"])
        self.assertEqual(snapshot["stage_worktree_sha256"], workspace._adoption_worktree_raw_fingerprint(
            self.git.writer, collection["changed_paths"],
        ))
        self.assertFalse(marker.exists(), "Candidate snapshot launched an untrusted clean filter")

    def test_collection_and_adoption_share_inert_filter_identity(self) -> None:
        """A pre-freeze clean filter must not run or alter the frozen diff."""
        manifest = self.manifest()
        source = self.git.writer / "src" / "app.py"
        source.write_text("new_value = 'lowercase'\n", encoding="utf-8")
        marker = self.root / "executed-collection-clean-filter"
        attr_raw = run(
            self.git.writer, "git", "rev-parse", "--git-path", "info/attributes",
        )
        attributes = Path(attr_raw)
        if not attributes.is_absolute():
            attributes = self.git.writer / attributes
        attributes.parent.mkdir(parents=True, exist_ok=True)
        attributes.write_text("src/app.py filter=collection_probe\n", encoding="utf-8")
        subprocess.run(
            ["git", "config", "--local", "filter.collection_probe.clean",
             f"sh -c 'touch {marker}; tr a-z A-Z'"],
            cwd=self.git.writer, check=True, capture_output=True,
        )
        self.assertEqual(
            run(self.git.writer, "git", "check-attr", "filter", "--", "src/app.py"),
            "src/app.py: filter: collection_probe",
        )

        collected = workspace._git_snapshot(manifest, workspace._run)
        self.assertTrue(collected["dirty"])
        self.assertIn("src/app.py", collected["changed_paths"])
        self.assertFalse(marker.exists(), "collection launched a mutable clean filter")
        adopted = workspace._git_snapshot(
            manifest, workspace._run,
            byte_reader=workspace._candidate_snapshot_checked_bytes,
        )
        self.assertEqual(collected["diff_sha256"], adopted["diff_sha256"])
        self.assertEqual(collected["changed_paths"], adopted["changed_paths"])
        writer_patch = workspace._materialize_writer_patch(
            manifest, collected, workspace._run,
        )
        self.assertEqual(writer_patch["type"], "patch")
        self.assertFalse(marker.exists(), "collection patch materializer ran a filter")

    def test_lane_candidate_adoption_blocks_outside_tracked_drift_before_commit(self) -> None:
        """Later tracked edits outside the Candidate must not advance the branch."""
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        before_head = run(self.git.writer, "git", "rev-parse", "HEAD")
        real_snapshot = workspace._adoption_candidate_snapshot

        def mutate_other_tracked_file(manifest_value, collection_value, candidate_value):
            snapshot = real_snapshot(manifest_value, collection_value, candidate_value)
            (self.git.writer / "tests" / "test_app.py").write_text(
                "def test_unsafe(): assert False\n", encoding="utf-8"
            )
            return snapshot

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace, "_adoption_candidate_snapshot",
                side_effect=mutate_other_tracked_file,
            ),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "staged Candidate worktree differs from frozen snapshot",
            ),
        ):
            workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), before_head)
        self.assertFalse(workspace._adoption_receipt_paths(manifest)["receipt"].exists())

    def test_candidate_raw_fingerprint_rejects_symlinked_parent(self) -> None:
        """A tracked path must not be read through a rewritten directory link."""
        self.git.add_writer()
        source = self.git.writer / "src"
        (source / "app.py").unlink()
        source.rmdir()
        outside = self.root / "outside-parent"
        outside.mkdir()
        (outside / "app.py").write_text("value = 1\n", encoding="utf-8")
        source.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "candidate adoption path ancestor is not a directory",
        ):
            workspace._adoption_worktree_raw_fingerprint(
                self.git.writer, ["src/app.py"]
            )

    def test_candidate_raw_fingerprint_rejects_initialized_submodule(self) -> None:
        """Gitlinks must not bypass raw fingerprint validation."""
        source = self.root / "module-source"
        subprocess.run(
            ["git", "init", "-b", "main", str(source)],
            check=True, capture_output=True,
        )
        for key, value in (("user.name", "Test"), ("user.email", "test@example.invalid")):
            subprocess.run(
                ["git", "config", key, value],
                cwd=source, check=True, capture_output=True,
            )
        (source / "inside.py").write_text("value = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=source, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "submodule base"],
            cwd=source, check=True, capture_output=True,
        )
        subprocess.run(
            ["git", "-c", "protocol.file.allow=always", "submodule", "add",
             str(source), "deps/module"],
            cwd=self.git.repo, check=True, capture_output=True,
        )
        subprocess.run(
            ["git", "commit", "-am", "register gitlink"],
            cwd=self.git.repo, check=True, capture_output=True,
        )
        self.git.base = run(self.git.repo, "git", "rev-parse", "HEAD")
        self.git.add_writer()
        subprocess.run(
            ["git", "-c", "protocol.file.allow=always", "submodule", "update", "--init"],
            cwd=self.git.writer, check=True, capture_output=True,
        )
        # A gitlink stores only a commit ID; raw directory metadata cannot
        # attest to initialized submodule contents. Reject both clean and
        # dirty submodules until content-verified adoption is supported.
        for dirty in (False, True):
            if dirty:
                (self.git.writer / "deps" / "module" / "inside.py").write_text(
                    "value = 2\n", encoding="utf-8"
                )
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "candidate adoption submodule requires verified content support",
            ):
                workspace._adoption_worktree_raw_fingerprint(
                    self.git.writer, ["src/app.py"]
                )

    def test_candidate_snapshot_rejects_race_before_raw_baseline(self) -> None:
        """Changes after the source diff must not become a trusted raw baseline."""
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        real_git_snapshot = workspace._git_snapshot

        def mutate_after_git_diff(manifest_value, runner, **kwargs):
            snapshot = real_git_snapshot(manifest_value, runner, **kwargs)
            (self.git.writer / "src" / "app.py").write_text(
                "replaced_after_git_diff = True\n", encoding="utf-8"
            )
            return snapshot

        with (
            mock.patch.object(
                workspace, "_git_snapshot", side_effect=mutate_after_git_diff,
            ),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "Candidate worktree changed during snapshot",
            ),
        ):
            workspace._adoption_candidate_snapshot(manifest, collection, candidate)
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), self.git.base)

    def test_candidate_raw_fingerprint_allows_directory_to_file_replacement(self) -> None:
        """Tracked descendants can be absent when their parent becomes a file."""
        pkg = self.git.repo / "src" / "pkg"
        pkg.mkdir()
        (pkg / "a.py").write_text("value = 1\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "src/pkg/a.py"], cwd=self.git.repo,
            check=True, capture_output=True,
        )
        subprocess.run(
            ["git", "commit", "-m", "tracked nested source"], cwd=self.git.repo,
            check=True, capture_output=True,
        )
        self.git.base = run(self.git.repo, "git", "rev-parse", "HEAD")
        self.git.add_writer()
        (self.git.writer / "src" / "pkg" / "a.py").unlink()
        (self.git.writer / "src" / "pkg").rmdir()
        (self.git.writer / "src" / "pkg").write_text(
            "regular file replacement\n", encoding="utf-8"
        )
        fingerprint = workspace._adoption_worktree_raw_fingerprint(
            self.git.writer, ["src/pkg", "src/pkg/a.py"]
        )
        self.assertRegex(fingerprint, r"^[a-f0-9]{64}$")

    def test_lane_candidate_adoption_rejects_staged_content_drift_after_freeze(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        before_head = run(self.git.writer, "git", "rev-parse", "HEAD")
        real_snapshot = workspace._adoption_candidate_snapshot

        def mutate_after_snapshot(
            manifest_value: dict,
            collection_value: dict,
            candidate_value: dict,
        ) -> dict:
            snapshot = real_snapshot(
                manifest_value, collection_value, candidate_value
            )
            (self.git.writer / "src" / "app.py").write_text(
                "tampered_after_freeze = True\n", encoding="utf-8"
            )
            return snapshot

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace,
                "_adoption_candidate_snapshot",
                side_effect=mutate_after_snapshot,
            ),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "staged Candidate worktree differs from frozen snapshot",
            ),
        ):
            workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), before_head)
        self.assertEqual(
            subprocess.run(
                ["git", "diff", "--cached", "--quiet", "--exit-code"],
                cwd=self.git.writer,
                check=False,
            ).returncode,
            0,
        )
        paths = workspace._adoption_receipt_paths(manifest)
        self.assertFalse(paths["intent"].exists())
        self.assertFalse(paths["receipt"].exists())

    def test_lane_candidate_adoption_revalidates_authority_before_ref_mutation(self) -> None:
        _lane, manifest, collection, candidate, _closed = self.closed_lane_candidate_fixture()
        before_head = run(self.git.writer, "git", "rev-parse", "HEAD")
        real_authority = workspace._require_adoption_lane_authority
        calls: list[int] = []

        def authority_then_handoff(manifest_value: dict) -> dict:
            calls.append(len(calls) + 1)
            if len(calls) == 2:
                raise workspace.AgentWorkspaceError(
                    "simulated lease handoff before ref mutation"
                )
            return real_authority(manifest_value)

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace,
                "_require_adoption_lane_authority",
                side_effect=authority_then_handoff,
            ),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "simulated lease handoff before ref mutation",
            ),
        ):
            workspace.grabowski_agent_workspace_adopt(
                manifest["workspace_id"],
                candidate["candidate_id"],
                collection["result_sha256"],
            )
        self.assertEqual(calls, [1, 2])
        self.assertEqual(run(self.git.writer, "git", "rev-parse", "HEAD"), before_head)
        paths = workspace._adoption_receipt_paths(manifest)
        self.assertTrue(paths["intent"].is_file())
        self.assertFalse(paths["receipt"].exists())



    def test_lane_backed_workspace_identity_is_generation_safe(self) -> None:
        lane_input = {
            "controller_actor": "controller:test",
            "scoped_writer_actor": "agent:test-writer",
            "source_kind": "thread_focus",
            "source_id": "thread-1",
            "repo": str(self.git.repo),
            "target_path": str(self.git.writer),
            "branch": "feat/writer",
            "base_head": self.git.base,
            "purpose": "test lane-backed workspace identity",
            "artifact_class": "implementation-worktree",
            "retention_until_unix": int(time.time()) + 3600,
            "ttl_seconds": 3600,
            "write_paths": ["src"],
        }
        first_lane = workspace.work_acquire._normalize(
            {**lane_input, "idempotency_key": "lane-generation-one"}
        )
        second_lane = workspace.work_acquire._normalize(
            {**lane_input, "idempotency_key": "lane-generation-two"}
        )
        self.assertEqual(first_lane["source"], second_lane["source"])
        self.assertEqual(first_lane["repo"], second_lane["repo"])
        self.assertEqual(first_lane["base_head"], second_lane["base_head"])
        self.assertNotEqual(first_lane["lane_id"], second_lane["lane_id"])

        first = workspace._lane_workspace_identity(
            "thread-1", self.git.repo, first_lane["lane_id"]
        )
        second = workspace._lane_workspace_identity(
            "thread-1", self.git.repo, second_lane["lane_id"]
        )
        self.assertNotEqual(first, second)
        self.assertTrue(first[0].endswith(first_lane["lane_id"]))
        self.assertTrue(second[0].endswith(second_lane["lane_id"]))
        self.assertEqual(first[0], first[1])
        self.assertEqual(second[0], second[1])

        legacy_digest = hashlib.sha256(
            "\n".join(
                ("thread_focus", "thread-1", str(self.git.repo), self.git.base)
            ).encode("utf-8")
        ).hexdigest()[:12]
        legacy_id = (
            f"gaw-{workspace._slug(self.git.repo.name, limit=18)}-thread-1-"
            f"{legacy_digest}"
        )
        self.assertEqual(
            workspace._workspace_identity(
                "thread_focus", "thread-1", self.git.repo, self.git.base
            ),
            (legacy_id, legacy_id),
        )

    def test_normalize_create_enforces_isolation_roles_and_scope(self) -> None:
        plan = workspace._normalize_create(
            binding_kind="thread_focus",
            binding_id="thread-1",
            repository=str(self.git.repo),
            expected_base_head=self.git.base,
            writer_branch="feat/new-writer",
            writer_worktree=str(self.root / "new-writer"),
            allowed_paths=["src"],
            forbidden_paths=["secrets"],
            writer_argv=["python3", "writer.py"],
            test_argv=["python3", "-m", "pytest"],
            review_argv=["reviewer", "--json"],
            runtime_seconds=600,
            memory_max_bytes=None,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        self.assertEqual(plan["roles"]["writer"]["access"], "write_worktree")
        self.assertEqual(
            plan["roles"]["writer"]["authority"], "advisory_contrast_only"
        )
        self.assertEqual(
            plan["role_ownership"]["authoritative_writer"], "chatgpt_operator"
        )
        self.assertEqual(
            plan["role_ownership"]["external_agent_authority"], "advisory_only"
        )
        self.assertTrue(plan["role_ownership"]["direct_implementation_required"])
        self.assertEqual(plan["roles"]["tests"]["access"], "read_only")
        self.assertFalse(any(role["merge_authority"] for role in plan["roles"].values()))
        self.assertNotEqual(plan["writer_worktree"], plan["repository"])
        self.assertTrue(any(key.startswith("service:repo-writer-") for key in plan["resources"]["lease_keys"]))
        self.assertEqual(plan["resources"]["task_host"], workspace.AGENT_WORKSPACE_TASK_HOST)
        self.assertEqual(set(plan), set(workspace.PLAN_FIELDS))

    def test_lane_backed_normalize_reuses_exact_lane_authority(self) -> None:
        lane = self.lane_receipt()
        plan = workspace._normalize_create(
            binding_kind="thread_focus",
            binding_id="thread-1",
            repository=str(self.git.repo),
            expected_base_head=self.git.base,
            writer_branch="feat/writer",
            writer_worktree=str(self.git.writer),
            allowed_paths=["src"],
            forbidden_paths=["secrets"],
            writer_argv=["true"],
            test_argv=["true"],
            review_argv=["true"],
            runtime_seconds=600,
            memory_max_bytes=None,
            runner=workspace._run,
            lane_id=lane["lane_id"],
            expected_lane_receipt_sha256=lane["receipt_sha256"],
        )

        self.assertEqual(
            plan["resources"]["ownership_mode"],
            workspace.WORKSPACE_OWNERSHIP_WORK_LANE,
        )
        self.assertEqual(plan["resources"]["owner_id"], f"lane:{lane['lane_id']}")
        self.assertEqual(
            plan["resources"]["lease_keys"], lane["inputs"]["resource_keys"]
        )
        self.assertEqual(plan["resources"]["workspace_owned_lease_keys"], [])
        self.assertEqual(
            plan["resources"]["lane_binding"]["receipt_sha256"],
            lane["receipt_sha256"],
        )
        self.assertEqual(plan["roles"]["writer"]["authority"], "lane_scoped_writer")
        self.assertEqual(
            plan["role_ownership"]["authoritative_writer"], "agent:test-writer"
        )

    def test_lane_backed_normalize_fails_closed_on_receipt_or_scope_drift(self) -> None:
        lane = self.lane_receipt()
        common = {
            "binding_kind": "thread_focus",
            "binding_id": "thread-1",
            "repository": str(self.git.repo),
            "expected_base_head": self.git.base,
            "writer_branch": "feat/writer",
            "writer_worktree": str(self.git.writer),
            "forbidden_paths": [],
            "writer_argv": ["true"],
            "test_argv": ["true"],
            "review_argv": ["true"],
            "runtime_seconds": 600,
            "memory_max_bytes": None,
            "runner": workspace._run,
            "lane_id": lane["lane_id"],
        }
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "digest drifted"):
            workspace._normalize_create(
                **common,
                allowed_paths=["src"],
                expected_lane_receipt_sha256="f" * 64,
            )
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "exactly match"):
            workspace._normalize_create(
                **common,
                allowed_paths=["tests"],
                expected_lane_receipt_sha256=lane["receipt_sha256"],
            )

    def test_existing_lane_workspace_accepts_exact_continuation_not_replay(self) -> None:
        lane = self.lane_receipt(idempotency_key="workspace-existing-continuation")
        # The real managed Checkout includes its immutable physical identity.
        # Supply that live identity in this isolated fixture before freezing
        # the workspace plan; the production verifier remains unchanged.
        with workspace.work_acquire._lane_lock(lane["lane_id"]) as path_to_receipt:
            current = workspace.work_acquire._read_state(path_to_receipt)
            current["worktree_receipt"]["lifecycle"]["physical_checkout"] = (
                workspace.physical_checkout.capture_physical_checkout_identity(
                    self.git.writer
                )
            )
            lane = workspace.work_acquire._write_state(path_to_receipt, current)
        manifest = self.lane_manifest(lane)
        original_sha = lane["receipt_sha256"]
        lifecycle = lane["worktree_receipt"]["lifecycle"]
        original_worktree_sha = "a" * 64
        preimage = {
            "schema_version": 1,
            "kind": "grabowski.work_lane_continuation_preimage",
            "lane_id": lane["lane_id"],
            "checkout_key": lifecycle["checkout_key"],
            "checkout_path": str(self.git.writer),
            "branch": "feat/writer",
            "head": self.git.base,
            "ensure_head": self.git.base,
            "physical_identity_sha256": lifecycle["physical_checkout"]["physical_identity_sha256"],
            "lifecycle_retention_until_unix": lifecycle["expires_at_unix"],
            "lifecycle_updated_at_unix": lifecycle["updated_at_unix"],
            "prior_worktree_receipt_sha256": original_worktree_sha,
        }
        preimage["preimage_sha256"] = workspace.work_acquire._sha(preimage)

        def store_continuation(*, attempt: int = 2, changed_preimage: dict | None = None) -> dict:
            with workspace.work_acquire._lane_lock(lane["lane_id"]) as receipt_path:
                current = workspace.work_acquire._read_state(receipt_path)
                return workspace.work_acquire._write_state(
                    receipt_path,
                    {
                        **current,
                        "decision": "CONTINUE_EXISTING",
                        "attempt_count": attempt,
                        "continuation_preimage": preimage if changed_preimage is None else changed_preimage,
                        "worktree_receipt": {
                            **current["worktree_receipt"],
                            "durable_receipt_sha256": original_worktree_sha,
                        },
                    },
                )

        renewed = store_continuation()
        self.assertNotEqual(original_sha, renewed["receipt_sha256"])
        # The immutable workspace still pins the original receipt SHA. The
        # renewed WorkAcquire receipt is revalidated, not copied into it.
        result = workspace._lane_binding_status(manifest, read_only=False)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["binding_sha256"], manifest["resources"]["lane_binding"]["binding_sha256"])
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "digest drifted"):
            workspace._lane_receipt(lane["lane_id"], original_sha)

        for case, attempt, changed in (
            ("replay", 1, preimage),
            ("missing_preimage", 2, {}),
            ("different_branch", 2, {**preimage, "branch": "feat/other"}),
            ("invalid_preimage_digest", 2, {**preimage, "preimage_sha256": "0" * 64}),
        ):
            with self.subTest(case=case):
                store_continuation(attempt=attempt, changed_preimage=changed)
                denied = workspace._lane_binding_status(manifest, read_only=False)
                self.assertFalse(denied["valid"], denied)
                self.assertIn("digest drifted", denied["error"])

    def test_lane_backed_normalize_rejects_configured_scoped_writer_command(self) -> None:
        lane = self.lane_receipt(
            scoped_writer_argv=["true"],
            idempotency_key="lane-with-configured-writer-command",
        )

        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "already configured a scoped writer command"
        ):
            self.normalize_lane(lane)

    def test_lane_backed_normalize_rejects_existing_writer_job(self) -> None:
        lane = self.lane_receipt(
            writer_job={"job_id": "existing-writer-job"},
            idempotency_key="lane-with-existing-writer-job",
        )

        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "already has scoped writer execution state"
        ):
            self.normalize_lane(lane)

    def test_lane_backed_normalize_rejects_insufficient_lease_horizon(self) -> None:
        observed_at = workspace._now()
        deadline = observed_at + 600
        lane = self.lane_receipt(idempotency_key="lane-short-lease-horizon")
        inspect_resource = workspace.resources.inspect_resource

        def short_lease(resource_key: str) -> dict:
            return {
                **inspect_resource(resource_key),
                "expires_at_unix": deadline - 1,
            }

        with (
            mock.patch.object(workspace, "_now", return_value=observed_at),
            mock.patch.object(
                workspace.resources, "inspect_resource", side_effect=short_lease
            ),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "lease does not cover workspace runtime deadline",
            ),
        ):
            self.normalize_lane(lane)

    def test_lane_backed_normalize_rejects_insufficient_lifecycle_horizon(self) -> None:
        observed_at = workspace._now()
        deadline = observed_at + 600
        lane = self.lane_receipt(
            idempotency_key="lane-short-lifecycle-horizon",
        )
        lifecycle_bindings = workspace.checkouts._lifecycle_bindings

        def short_lifecycle(checkout_keys: list[str]) -> dict:
            return {
                key: {**record, "retention_until_unix": deadline - 1}
                for key, record in lifecycle_bindings(checkout_keys).items()
            }

        with (
            mock.patch.object(workspace, "_now", return_value=observed_at),
            mock.patch.object(
                workspace.checkouts,
                "_lifecycle_bindings",
                side_effect=short_lifecycle,
            ),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "live work lane checkout lifecycle does not cover workspace runtime deadline",
            ),
        ):
            self.normalize_lane(lane)

    def _assert_lane_backed_horizon_is_accepted(
        self, *, extra_seconds: int, idempotency_key: str
    ) -> None:
        observed_at = workspace._now()
        deadline = observed_at + 600
        horizon = deadline + extra_seconds
        inspect_resource = workspace.resources.inspect_resource
        lifecycle_bindings = workspace.checkouts._lifecycle_bindings
        lane = self.lane_receipt(
            lifecycle_expires_at_unix=horizon,
            idempotency_key=idempotency_key,
        )

        def lease_at_horizon(resource_key: str) -> dict:
            return {
                **inspect_resource(resource_key),
                "expires_at_unix": horizon,
            }

        def lifecycle_at_horizon(checkout_keys: list[str]) -> dict:
            return {
                key: {**record, "retention_until_unix": horizon}
                for key, record in lifecycle_bindings(checkout_keys).items()
            }

        with (
            mock.patch.object(workspace, "_now", return_value=observed_at),
            mock.patch.object(
                workspace.resources,
                "inspect_resource",
                side_effect=lease_at_horizon,
            ),
            mock.patch.object(
                workspace.checkouts,
                "_lifecycle_bindings",
                side_effect=lifecycle_at_horizon,
            ),
        ):
            plan = self.normalize_lane(lane)

        self.assertEqual(plan["resources"]["runtime_deadline_unix"], deadline)
        self.assertEqual(
            plan["resources"]["lane_binding"]["runtime_deadline_unix"],
            deadline,
        )

    def test_lane_backed_normalize_accepts_exact_runtime_horizon(self) -> None:
        self._assert_lane_backed_horizon_is_accepted(
            extra_seconds=0,
            idempotency_key="lane-exact-runtime-horizon",
        )

    def test_lane_backed_normalize_accepts_sufficient_runtime_horizon(self) -> None:
        self._assert_lane_backed_horizon_is_accepted(
            extra_seconds=60,
            idempotency_key="lane-sufficient-runtime-horizon",
        )

    def test_lane_backed_later_revalidation_uses_stored_runtime_deadline(self) -> None:
        observed_at = workspace._now()
        deadline = observed_at + 600
        lane = self.lane_receipt(
            lifecycle_expires_at_unix=deadline,
            idempotency_key="lane-stable-runtime-deadline",
        )
        inspect_resource = workspace.resources.inspect_resource
        lifecycle_bindings = workspace.checkouts._lifecycle_bindings

        def lease_at_deadline(resource_key: str, *, read_only: bool = False) -> dict:
            return {
                **inspect_resource(resource_key),
                "expires_at_unix": deadline,
            }

        def lifecycle_at_deadline(checkout_keys: list[str]) -> dict:
            return {
                key: {**record, "retention_until_unix": deadline}
                for key, record in lifecycle_bindings(checkout_keys).items()
            }

        with (
            mock.patch.object(workspace, "_now", return_value=observed_at),
            mock.patch.object(
                workspace.resources,
                "inspect_resource",
                side_effect=lease_at_deadline,
            ),
            mock.patch.object(
                workspace.checkouts,
                "_lifecycle_bindings",
                side_effect=lifecycle_at_deadline,
            ),
        ):
            plan = self.normalize_lane(lane)

        # This verifies the retained runtime horizon, not WAL availability.
        # Use a checkpointed copy so strict READ_ONLY checkout observation
        # does not depend on the lifetime of setup-time writer connections.
        checkout_snapshot = self.root / "horizon-checkout-snapshot.sqlite3"
        source = sqlite3.connect(workspace.checkouts.CHECKOUT_DB)
        target = sqlite3.connect(checkout_snapshot)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        with (
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_snapshot),
            mock.patch.object(workspace, "_now", return_value=observed_at + 300),
            mock.patch.object(
                workspace.resources,
                "inspect_resource",
                side_effect=lease_at_deadline,
            ),
            mock.patch.object(
                workspace.checkouts,
                "_lifecycle_bindings",
                side_effect=lifecycle_at_deadline,
            ),
        ):
            status = workspace._lane_binding_status(plan)

        self.assertTrue(status["valid"])
        self.assertEqual(plan["resources"]["runtime_deadline_unix"], deadline)
        stored_manifest = {
            **plan,
            "plan_sha256": workspace._sha256_json(plan),
        }
        (self.state / plan["workspace_id"]).mkdir(mode=0o700)
        workspace._write_manifest(stored_manifest)
        with mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_snapshot):
            self.assertEqual(
                workspace._existing_lane_runtime_deadline(
                    lane_id=lane["lane_id"],
                    binding_id="thread-1",
                    repository=str(self.git.repo),
                ),
                deadline,
            )

    def test_lane_backed_readonly_reuses_existing_lock_without_mutation(self) -> None:
        lane = self.lane_receipt(idempotency_key="lane-existing-readonly-lock")
        lock = self.lane_state / f"{lane['lane_id']}.lock"
        self.assertTrue(lock.is_file())
        original = lock.read_bytes()
        before = lock.stat()
        with mock.patch.object(
            workspace.work_acquire,
            "_lane_lock",
            side_effect=AssertionError("READ_ONLY may not create or chmod a lane lock"),
        ) as mutating_lock:
            receipt = workspace._lane_receipt(
                lane["lane_id"], lane["receipt_sha256"], read_only=True
            )
        self.assertEqual(receipt["lane_id"], lane["lane_id"])
        self.assertEqual(lock.read_bytes(), original)
        self.assertEqual(lock.stat().st_ctime_ns, before.st_ctime_ns)
        mutating_lock.assert_not_called()

        # An absent lock fails closed rather than being created by a status call.
        lock.unlink()
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "work lane receipt is not safely readable"
        ):
            workspace._lane_receipt(
                lane["lane_id"], lane["receipt_sha256"], read_only=True
            )
        self.assertFalse(lock.exists())

    def test_readonly_workspace_root_is_not_created_when_absent(self) -> None:
        root = self.root / "absent-workspace-state"
        with mock.patch.object(workspace, "WORKSPACE_ROOT", root):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError, "agent workspace root is unavailable"
            ):
                workspace._workspace_dir("gaw-absent-workspace")
        self.assertFalse(root.exists())

    def test_lane_backed_status_gates_live_checkout_wal_read_marks(self) -> None:
        lane = self.lane_receipt(idempotency_key="lane-strict-checkout-wal")
        plan = self.normalize_lane(lane)
        database = workspace.checkouts.CHECKOUT_DB
        keeper = workspace.checkouts._database()
        try:
            keeper.execute("BEGIN IMMEDIATE")
            keeper.execute("UPDATE metadata SET value=value WHERE key='schema_version'")
            keeper.commit()
            wal = Path(str(database) + "-wal")
            shm = Path(str(database) + "-shm")
            self.assertTrue(wal.is_file())
            self.assertTrue(shm.is_file())
            # Logical DB and committed WAL bytes are immutable for a reader.
            # Existing SHM may change only as SQLite updates transient read marks.
            before = {path: path.read_bytes() for path in (database, wal)}
            shm_inode = shm.stat().st_ino
            before_shm = shm.read_bytes()
            with mock.patch.object(
                workspace.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("WAL SHM mutation admission denied"),
            ) as denied_gate:
                denied = workspace._lane_binding_status(plan)
            # A status-only caller cannot update SQLite SHM read marks.
            self.assertFalse(denied["valid"], denied)
            self.assertIn("WAL SHM mutation admission denied", denied["error"])
            denied_gate.assert_any_call("resource_lease")
            self.assertEqual(before_shm, shm.read_bytes())
            # An admitted operator may pin a normal live WAL snapshot.
            with mock.patch.object(
                workspace.operator, "_require_operator_mutation"
            ) as admitted_gate:
                observed = workspace._lane_binding_status(plan)
            self.assertTrue(observed["valid"], observed)
            admitted_gate.assert_any_call("resource_lease")
            self.assertEqual(
                before, {path: path.read_bytes() for path in (database, wal)}
            )
            self.assertEqual(shm_inode, shm.stat().st_ino)
        finally:
            keeper.close()

    def test_lane_backed_writer_validation_survives_live_resource_wal(self) -> None:
        lane = self.lane_receipt(idempotency_key="lane-writer-live-resource-wal")
        plan = self.normalize_lane(lane)
        keeper = workspace.resources._database()
        try:
            keeper.execute("BEGIN IMMEDIATE")
            keeper.execute("UPDATE metadata SET value=value WHERE key='schema_version'")
            keeper.commit()
            self.assertTrue(Path(str(workspace.resources.RESOURCE_DB) + "-wal").is_file())
            self.assertTrue(Path(str(workspace.resources.RESOURCE_DB) + "-shm").is_file())
            self.assertTrue(workspace._lane_binding_status(plan)["valid"])
            with mock.patch.object(
                workspace.operator, "_require_operator_mutation"
            ) as mutation_gate:
                result = workspace._require_live_lane_binding(plan)
            self.assertTrue(result["valid"])
            # Every nested SQLite/lease read rechecks mutation admission.
            self.assertGreaterEqual(mutation_gate.call_count, 1)
            self.assertEqual([mock.call("resource_lease")] * mutation_gate.call_count, mutation_gate.call_args_list)
        finally:
            keeper.close()
        # Depending on SQLite/Python shutdown timing, sidecars may remain.
        # A complete pair is permitted; an orphaned WAL or SHM must fail closed.
        wal = Path(str(workspace.resources.RESOURCE_DB) + "-wal")
        shm = Path(str(workspace.resources.RESOURCE_DB) + "-shm")
        checkout_wal = Path(str(workspace.checkouts.CHECKOUT_DB) + "-wal")
        checkout_shm = Path(str(workspace.checkouts.CHECKOUT_DB) + "-shm")
        observed = workspace._lane_binding_status(plan)
        unpaired = wal.exists() != shm.exists() or checkout_wal.exists() != checkout_shm.exists()
        if unpaired:
            self.assertFalse(observed["valid"])
            self.assertIn("Strict read-only snapshot unavailable", observed["error"])
        else:
            self.assertTrue(observed["valid"], observed)
        # The exact lease must remain readable from a genuinely quiescent
        # SQLite backup, independent of other fixture writers' lifetimes.
        snapshot = self.root / "quiescent-resource-snapshot.sqlite3"
        source = sqlite3.connect(workspace.resources.RESOURCE_DB)
        target = sqlite3.connect(snapshot)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        self.assertFalse(Path(str(snapshot) + "-wal").exists())
        self.assertFalse(Path(str(snapshot) + "-shm").exists())
        checkout_snapshot = self.root / "quiescent-checkout-snapshot.sqlite3"
        checkout_source = sqlite3.connect(workspace.checkouts.CHECKOUT_DB)
        checkout_target = sqlite3.connect(checkout_snapshot)
        try:
            checkout_source.backup(checkout_target)
        finally:
            checkout_target.close()
            checkout_source.close()
        self.assertFalse(Path(str(checkout_snapshot) + "-wal").exists())
        self.assertFalse(Path(str(checkout_snapshot) + "-shm").exists())
        with (
            mock.patch.object(workspace.resources, "RESOURCE_DB", snapshot),
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_snapshot),
        ):
            self.assertTrue(workspace._lane_binding_status(plan)["valid"])

    def test_lane_backed_writer_denial_precedes_resource_store_inspection(self) -> None:
        lane = self.lane_receipt(idempotency_key="lane-writer-denied-before-sqlite")
        plan = self.normalize_lane(lane)
        with (
            mock.patch.object(
                workspace.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("resource mutation denied"),
            ) as gate,
            mock.patch.object(workspace.resources, "inspect_resource") as inspect,
        ):
            with self.assertRaisesRegex(PermissionError, "resource mutation denied"):
                workspace._require_live_lane_binding(plan)
        gate.assert_called_once_with("resource_lease")
        inspect.assert_not_called()

    def test_legacy_lane_validation_does_not_acquire_new_resource_authority(self) -> None:
        legacy = self.manifest(with_writer=False)
        with mock.patch.object(
            workspace.operator, "_require_operator_mutation",
            side_effect=AssertionError("legacy workspace must not request a lane resource gate"),
        ) as gate:
            result = workspace._require_live_lane_binding(legacy)
        self.assertTrue(result["valid"])
        gate.assert_not_called()

    def test_lane_backed_status_fails_closed_when_strict_resource_snapshot_unavailable(self) -> None:
        lane = self.lane_receipt(idempotency_key="lane-strict-resource-readonly")
        plan = self.normalize_lane(lane)
        with mock.patch.object(
            workspace.resources,
            "inspect_resource",
            side_effect=RuntimeError("strict resource WAL unavailable"),
        ) as reader:
            status = workspace._lane_binding_status(plan)
        self.assertFalse(status["valid"])
        self.assertIn("lease is not observable", status["error"])
        reader.assert_called()
        self.assertIs(reader.call_args.kwargs["read_only"], True)

    def test_lane_backed_create_failure_preserves_lane_resources(self) -> None:
        lane = self.lane_receipt()
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace, "_role_toolchain_preflight", side_effect=missing_module_preflight
            ),
            mock.patch.object(workspace.resources, "acquire_resources") as acquire,
            mock.patch.object(workspace.resources, "release_resources") as release,
            mock.patch.object(workspace, "_assess_new_agent_workspace") as admission,
            mock.patch.object(workspace, "_reserve_writer_checkout_lifecycle") as reserve,
            mock.patch.object(workspace, "_bind_writer_checkout_lifecycle") as bind,
            mock.patch.object(workspace, "_remove_created_worktree") as remove,
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError, "writer toolchain preflight failed"
            ):
                workspace.grabowski_agent_workspace_create(
                    binding_kind="thread_focus",
                    binding_id="thread-1",
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/writer",
                    writer_worktree=str(self.git.writer),
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                    lane_id=lane["lane_id"],
                    expected_lane_receipt_sha256=lane["receipt_sha256"],
                )
        acquire.assert_not_called()
        release.assert_not_called()
        admission.assert_not_called()
        reserve.assert_not_called()
        bind.assert_not_called()
        remove.assert_not_called()
        self.assertTrue(self.git.writer.exists())
        with workspace.work_acquire._lane_lock(lane["lane_id"]) as path:
            observed = workspace.work_acquire._read_state(path)
        self.assertEqual(observed["receipt_sha256"], lane["receipt_sha256"])
        failure = workspace._load_json(
            self.state
            / workspace._lane_workspace_identity(
                "thread-1", self.git.repo, lane["lane_id"]
            )[0]
            / "create-failure.json"
        )
        self.assertTrue(failure["lane_resources_preserved"])
        self.assertFalse(failure["workspace_resources_owned"])
        self.assertFalse(failure["worktree_create_attempted"])

    def test_lane_backed_create_reuses_lane_without_second_ownership_lifecycle(self) -> None:
        lane = self.lane_receipt()

        def fake_task_start(**kwargs):
            return {
                "task": {
                    "task_id": "lane-writer-task",
                    "host": kwargs["host"],
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.resources, "acquire_resources") as acquire,
            mock.patch.object(workspace.resources, "release_resources") as release,
            mock.patch.object(
                workspace.work_admission, "require_repository_admission"
            ) as repository_admission,
            mock.patch.object(workspace, "_assess_new_agent_workspace") as admission,
            mock.patch.object(workspace, "_reserve_writer_checkout_lifecycle") as reserve,
            mock.patch.object(workspace, "_bind_writer_checkout_lifecycle") as bind,
            mock.patch.object(workspace, "_run", wraps=workspace._run) as runner,
            mock.patch.object(
                workspace.tasks, "grabowski_task_start", side_effect=fake_task_start
            ) as task_start,
            mock.patch.object(
                workspace,
                "_create_tmux",
                return_value={
                    "captain": "%1",
                    "writer": "%2",
                    "tests": "%3",
                    "review": "%4",
                },
            ),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_create(
                binding_kind="thread_focus",
                binding_id="thread-1",
                repository=str(self.git.repo),
                expected_base_head=self.git.base,
                writer_branch="feat/writer",
                writer_worktree=str(self.git.writer),
                allowed_paths=["src"],
                writer_argv=["true"],
                test_argv=["true"],
                review_argv=["true"],
                runtime_seconds=600,
                lane_id=lane["lane_id"],
                expected_lane_receipt_sha256=lane["receipt_sha256"],
            )

        acquire.assert_not_called()
        release.assert_not_called()
        repository_admission.assert_not_called()
        admission.assert_not_called()
        reserve.assert_not_called()
        bind.assert_not_called()
        self.assertFalse(
            any(
                list(call.args[1])[:3] == ["git", "worktree", "add"]
                for call in runner.call_args_list
            )
        )
        task_start.assert_called_once()
        self.assertIsNone(task_start.call_args.kwargs["resource_keys"])
        manifest = result["workspace"]
        lane_binding = manifest["resources"]["lane_binding"]
        self.assertEqual(manifest["creation_state"], "ready")
        self.assertIsNone(result["resource_lease"])
        self.assertEqual(manifest["writer_worktree"], str(self.git.writer))
        self.assertEqual(lane_binding["receipt_sha256"], lane["receipt_sha256"])
        self.assertEqual(
            manifest["work_admission"], lane["worktree_receipt"]["work_admission"]
        )
        self.assertEqual(
            manifest["checkout_lifecycle"]["checkout_key"],
            lane["worktree_receipt"]["lifecycle"]["checkout_key"],
        )
        # Creation may leave resource and checkout WAL sidecars from setup
        # writers. READ_ONLY must fail closed there; test a quiescent backup
        # of *both* stores rather than relaxing the runtime security gate.
        checkout_snapshot = self.root / "reuse-checkout-snapshot.sqlite3"
        resource_snapshot = self.root / "reuse-resource-snapshot.sqlite3"
        for original, snapshot in (
            (workspace.checkouts.CHECKOUT_DB, checkout_snapshot),
            (workspace.resources.RESOURCE_DB, resource_snapshot),
        ):
            source = sqlite3.connect(original)
            target = sqlite3.connect(snapshot)
            try:
                source.backup(target)
            finally:
                target.close()
                source.close()
            self.assertFalse(Path(str(snapshot) + "-wal").exists())
            self.assertFalse(Path(str(snapshot) + "-shm").exists())
        with (
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_snapshot),
            mock.patch.object(workspace.resources, "RESOURCE_DB", resource_snapshot),
        ):
            status = workspace._lane_binding_status(manifest)
            self.assertTrue(status["valid"], status)
        for key in lane["inputs"]["resource_keys"]:
            lease = workspace.resources.inspect_resource(key)
            self.assertEqual(lease["owner_id"], f"lane:{lane['lane_id']}")
        self.assertTrue(self.git.writer.exists())

        # The same already-admitted create/reuse path must work when both
        # resource and checkout stores have live WAL/SHM from active writers.
        keepers = (workspace.resources._database(), workspace.checkouts._database())
        try:
            for keeper in keepers:
                keeper.execute("BEGIN IMMEDIATE")
                keeper.execute("UPDATE metadata SET value=value WHERE key='schema_version'")
                keeper.commit()
            for database in (workspace.resources.RESOURCE_DB, workspace.checkouts.CHECKOUT_DB):
                self.assertTrue(Path(str(database) + "-wal").is_file())
                self.assertTrue(Path(str(database) + "-shm").is_file())
            with (
                mock.patch.object(workspace.operator, "_require_operator_mutation") as mutation_gate,
                mock.patch.object(workspace, "_tmux_has_session", return_value=False),
                mock.patch.object(
                    workspace, "_task_public",
                    return_value={"task_id": manifest["tasks"]["writer"], "state": "running"},
                ),
                mock.patch.object(
                    workspace, "_writer_create_identity",
                    return_value={"writer_head": manifest["expected_base_head"], "writer_branch_matches": True},
                ),
            ):
                reuse = workspace._existing_workspace_response(
                    directory=self.state / manifest["workspace_id"],
                    plan=workspace._plan_from_manifest(manifest),
                    plan_sha256=manifest["plan_sha256"],
                )
            self.assertEqual(reuse["state"], "creation_runtime_incomplete", reuse)
            self.assertTrue(reuse["lane_binding_status"]["valid"], reuse)
            self.assertNotIn("work_lane_binding_invalid", reuse["runtime_errors"])
            mutation_gate.assert_any_call("resource_lease")
        finally:
            for keeper in keepers:
                keeper.close()

    def test_writer_handoff_eligibility_retains_authorized_wal_aware_lane_validation(self) -> None:
        lane = self.lane_receipt(idempotency_key="writer-handoff-live-wal")
        manifest = self.lane_manifest(lane)
        writer = {"state": "failed", "terminal": True}
        snapshot = {
            "writer_branch_matches": True,
            "writer_head": manifest["expected_base_head"],
            "dirty": False,
            "scope_passed": True,
        }
        keepers = (workspace.resources._database(), workspace.checkouts._database())
        try:
            databases = (workspace.resources.RESOURCE_DB, workspace.checkouts.CHECKOUT_DB)
            for connection in keepers:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("UPDATE metadata SET value=value WHERE key='schema_version'")
                connection.commit()
            sidecars = [
                Path(str(database) + suffix)
                for database in databases for suffix in ("-wal", "-shm")
            ]
            self.assertTrue(all(path.is_file() for path in sidecars))
            before = {
                str(path): path.read_bytes()
                for database in databases
                for path in (database, Path(str(database) + "-wal"))
            }
            # SHM read-mark bytes are allowed to vary. Identity and data/WAL
            # durability remain independently asserted under actual SQLite locks.
            shms = {str(database): Path(str(database) + "-shm").stat().st_ino
                    for database in databases}
            with (
                mock.patch.object(workspace, "_writer_attempts", return_value=[{"actor": "initial_writer"}]),
                mock.patch.object(workspace, "_writer_task_binding_reasons", return_value=[]),
                mock.patch.object(workspace, "_route_gate", return_value=({}, True, False)),
            ):
                with mock.patch.object(
                    workspace.operator, "_require_operator_mutation"
                ) as mutation_gate:
                    result = workspace._writer_handoff_eligibility(
                        manifest, writer, snapshot, read_only=False
                    )
                self.assertNotIn("work_lane_binding_invalid", result["reasons"], result)
                self.assertNotIn("checkout_lifecycle_unobservable", result["reasons"], result)
                self.assertNotIn("workspace_lease_unobservable", result["reasons"], result)
                mutation_gate.assert_any_call("resource_lease")

                with mock.patch.object(
                    workspace.operator,
                    "_require_operator_mutation",
                    side_effect=PermissionError("resource mutation denied"),
                ):
                    with self.assertRaisesRegex(PermissionError, "resource mutation denied"):
                        workspace._writer_handoff_eligibility(
                            manifest, writer, snapshot, read_only=False
                        )

                # Status-only access must also pass admission when native WAL
                # observation would mutate existing SHM read marks.
                with mock.patch.object(
                    workspace.operator, "_require_operator_mutation"
                ) as admission:
                    admitted = workspace._writer_handoff_eligibility(
                        manifest, writer, snapshot, read_only=True
                    )
                admission.assert_any_call("resource_lease")
                self.assertNotIn("work_lane_binding_invalid", admitted["reasons"])
                self.assertNotIn("checkout_lifecycle_unobservable", admitted["reasons"])
                self.assertNotIn("workspace_lease_unobservable", admitted["reasons"])
                before_denied_shm = {
                    str(database): Path(str(database) + "-shm").read_bytes()
                    for database in databases
                }
                with mock.patch.object(
                    workspace.operator, "_require_operator_mutation",
                    side_effect=PermissionError("WAL SHM admission denied"),
                ) as denied_gate:
                    denied = workspace._writer_handoff_eligibility(
                        manifest, writer, snapshot, read_only=True
                    )
                denied_gate.assert_any_call("resource_lease")
                self.assertIn("work_lane_binding_invalid", denied["reasons"])
                self.assertIn("checkout_lifecycle_unobservable", denied["reasons"])
                self.assertIn("workspace_lease_unobservable", denied["reasons"])
                self.assertEqual(
                    before_denied_shm,
                    {
                        str(database): Path(str(database) + "-shm").read_bytes()
                        for database in databases
                    },
                )
                for filename, payload in before.items():
                    self.assertEqual(Path(filename).read_bytes(), payload)
                for database in databases:
                    shm = Path(str(database) + "-shm")
                    self.assertEqual(shms[str(database)], shm.stat().st_ino)
        finally:
            for connection in keepers:
                connection.close()

    def test_workspace_lifecycle_classification_rechecks_git_capability_before_inventory(self) -> None:
        manifest = self.manifest(with_writer=False)
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.operator, "_require_operator_capability",
                side_effect=PermissionError("git_cli denied"),
            ) as git_gate,
            mock.patch.object(workspace.checkouts, "checkout_inventory") as inventory,
        ):
            with self.assertRaisesRegex(PermissionError, "git_cli denied"):
                workspace._workspace_lifecycle_classification(
                    manifest, {}, observed_at_unix=workspace._now()
                )
        git_gate.assert_called_once_with("git_cli")
        inventory.assert_not_called()

    def test_lane_backed_close_preserves_lane_ownership_and_satisfies_close(self) -> None:
        lane = self.lane_receipt()
        manifest = self.lane_manifest(lane)
        (self.git.writer / "src" / "app.py").write_text("value = 2\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(
            manifest,
            {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
            },
        )
        with (
            mock.patch.object(
                workspace, "_task_public", return_value={"state": "completed", "terminal": True}
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.resources, "release_resources") as release,
            mock.patch.object(
                workspace.checkouts, "_mark_checkout_completed_retained"
            ) as lifecycle_mutation,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"],
                snapshot["writer_head"],
                snapshot["diff_sha256"],
                collection["result_sha256"],
            )
            cleanup_plan = workspace._workspace_cleanup_plan_data(
                workspace._manifest(manifest["workspace_id"])
            )
        release.assert_not_called()
        lifecycle_mutation.assert_not_called()
        receipt = result["close_receipt"]
        self.assertEqual(receipt["state"], "complete")
        self.assertFalse(receipt["resources_released"])
        self.assertTrue(receipt["lane_resources_preserved"])
        self.assertFalse(receipt["workspace_resources_owned"])
        self.assertEqual(
            receipt["remaining_resource_keys"],
            sorted(lane["inputs"]["resource_keys"]),
        )
        self.assertEqual(
            receipt["checkout_lifecycle_decision"]["selected_action"],
            "preserve_lane_owned",
        )
        self.assertEqual(
            result["execution_outcome_binding"]["state"],
            "not_applicable_lane_backed",
        )
        self.assertTrue(
            workspace._close_integrity_status(
                workspace._manifest(manifest["workspace_id"]), receipt
            )["valid"]
        )
        lease_item = next(
            item
            for item in result["external_closeout_checklist"]
            if item["item"] == "workspace_lease_release"
        )
        self.assertEqual(lease_item["status"], "verified")
        self.assertTrue(cleanup_plan["closed"])
        self.assertEqual(cleanup_plan["lifecycle_state"], "lane_owned_preserved")
        self.assertFalse(cleanup_plan["eligible"])
        self.assertIn(
            "lane_owned_checkout_preserved",
            {item["code"] for item in cleanup_plan["blockers"]},
        )
        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError, "requires a valid terminal Work Lane closeout"
            ):
                workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    cleanup_plan["plan_sha256"],
                    confirmation="archive-and-remove-worktree",
                )
        self.assertTrue(self.git.writer.exists())

    def test_lane_backed_complete_close_becomes_archive_eligible_after_valid_lane_terminalization(self) -> None:
        lane = self.lane_receipt()
        manifest = self.lane_manifest(lane)
        owner_id = f"lane:{lane['lane_id']}"
        close_receipt = signed_receipt(
            {
                "schema_version": 1,
                "workspace_id": manifest["workspace_id"],
                "state": "complete",
                "closure_outcome": "successful",
                "resources_released": False,
                "lane_resources_preserved": True,
                "workspace_resources_owned": False,
                "released_resource_keys": [],
                "remaining_resource_keys": sorted(lane["inputs"]["resource_keys"]),
                "checkout_lifecycle_decision": {
                    "selected_action": "preserve_lane_owned",
                    "ownership_satisfied": True,
                    "owner_id": owner_id,
                },
            }
        )
        manifest["close_receipt"] = close_receipt
        workspace._atomic_json(
            workspace._workspace_dir(manifest["workspace_id"])
            / "close-receipt.json",
            close_receipt,
        )
        workspace._write_manifest(manifest)
        self.assertTrue(
            workspace._close_integrity_status(manifest, close_receipt)["valid"]
        )

        terminal_lane = self.terminalize_lane_no_change(lane, manifest)

        with (
            mock.patch.object(workspace, "_git_snapshot", return_value={"dirty": False}),
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
        ):
            status = workspace._status_data(workspace._manifest(manifest["workspace_id"]))
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(
                workspace,
                "_workspace_cleanup_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
        ):
            cleanup_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]

        self.assertFalse(status["lane_binding_status"]["valid"])
        self.assertFalse(status["creation_ready"])
        self.assertTrue(status["close_integrity"]["valid"])
        self.assertTrue(status["closed"])
        self.assertFalse(status["closeable"])
        self.assertFalse(status["success_ready"])
        self.assertTrue(cleanup_plan["closed"])
        self.assertEqual(cleanup_plan["lifecycle_state"], "archive_eligible", cleanup_plan)
        self.assertTrue(cleanup_plan["eligible"], cleanup_plan)
        self.assertTrue(cleanup_plan["archive_eligible"])
        self.assertNotIn(
            "lane_owned_checkout_preserved",
            {item["code"] for item in cleanup_plan["blockers"]},
        )
        terminal_evidence = cleanup_plan["stale_reconciliation"][
            "terminal_lane_reconciliation"
        ]
        self.assertTrue(terminal_evidence["valid"], terminal_evidence)
        self.assertEqual(
            terminal_evidence["terminal_receipt_sha256"],
            terminal_lane["receipt_sha256"],
        )
        self.assertEqual(terminal_evidence["live_owner_lease_count"], 0)

        lifecycle_bindings = workspace.checkouts._lifecycle_bindings

        def reopened_lifecycle(checkout_keys: list[str]) -> dict:
            observed = lifecycle_bindings(checkout_keys)
            return {
                key: {**record, "phase": "active"}
                for key, record in observed.items()
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(
                workspace,
                "_workspace_cleanup_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(
                workspace.checkouts,
                "_lifecycle_bindings",
                side_effect=reopened_lifecycle,
            ),
        ):
            drift_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertFalse(drift_plan["eligible"], drift_plan)
        self.assertEqual(drift_plan["lifecycle_state"], "lane_owned_preserved")
        drift_blocker = next(
            item for item in drift_plan["blockers"]
            if item["code"] == "lane_owned_checkout_preserved"
        )
        self.assertIn("current checkout lifecycle", drift_blocker["error"])

        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError, "work lane binding is not live and exact"
            ):
                workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(
                workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()
            ),
            mock.patch.object(workspace.checkouts.base, "_append_audit"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(
                workspace,
                "_workspace_cleanup_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
        ):
            archived = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                cleanup_plan["plan_sha256"],
                confirmation="archive-and-remove-worktree",
            )
        self.assertEqual(archived["state"], "archived_waiting_for_cleanup")
        self.assertTrue(archived["requires_fresh_cleanup_plan"])
        self.assertTrue(self.git.writer.exists())
        persisted = workspace._manifest(manifest["workspace_id"])
        cleanup_intent = persisted["workspace_cleanup_intent"]
        expected_physical = cleanup_intent["checkout_physical_identity"]
        self.assertEqual(
            expected_physical["physical_identity_sha256"],
            cleanup_plan["checkout"]["physical_identity"]["physical_identity_sha256"],
        )
        replacement_physical = {
            **expected_physical,
            "physical_identity_sha256": "f" * 64,
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(
                workspace,
                "_workspace_cleanup_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(
                workspace.physical_checkout,
                "capture_physical_checkout_identity",
                return_value=replacement_physical,
            ),
        ):
            replaced_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertFalse(replaced_plan["eligible"], replaced_plan)
        self.assertEqual(replaced_plan["lifecycle_state"], "lane_owned_preserved")
        replaced_blocker = next(
            item for item in replaced_plan["blockers"]
            if item["code"] == "lane_owned_checkout_preserved"
        )
        self.assertIn("physical checkout identity changed", replaced_blocker["error"])

    def test_terminal_lane_cleanup_rejects_recreated_checkout_before_first_plan(self) -> None:
        lane = self.lane_receipt(idempotency_key="terminal-lane-recreated-checkout")
        manifest = self.lane_manifest(lane)
        terminal = self.terminalize_lane_no_change(lane, manifest)
        terminal_evidence = workspace._terminal_lane_reconciliation_binding(manifest)
        self.assertTrue(terminal_evidence["valid"], terminal_evidence)
        original_physical = terminal["terminal_closeout"]["checkout_physical_identity"]
        lifecycle = lane["worktree_receipt"]["lifecycle"]

        subprocess.run(
            ["git", "worktree", "remove", "--force", str(self.git.writer)],
            cwd=self.git.repo, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            ["git", "worktree", "add", str(self.git.writer), "feat/writer"],
            cwd=self.git.repo, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        replacement_physical = workspace.physical_checkout.capture_physical_checkout_identity(
            self.git.writer
        )
        self.assertNotEqual(
            original_physical["physical_identity_sha256"],
            replacement_physical["physical_identity_sha256"],
        )
        checkout_state = {
            "exists": True,
            "checkout_key": lifecycle["checkout_key"],
            "head": self.git.base,
            "branch": "feat/writer",
            "physical_identity": replacement_physical,
        }

        continuity = workspace._terminal_lane_cleanup_continuity(
            manifest, terminal_evidence, checkout_state, None
        )

        self.assertFalse(continuity["valid"], continuity)
        self.assertIn("terminal checkout physical identity changed", continuity["error"])

    def test_terminal_lane_blocked_followup_is_not_cleanup_authority(self) -> None:
        lane = self.lane_receipt(idempotency_key="terminal-lane-blocked-followup")
        manifest = self.lane_manifest(lane)
        observation = workspace.work_acquire.lane_closeout.LaneCloseoutObservation(
            lane_id=lane["lane_id"],
            repository=str(self.git.repo),
            workspace=str(self.git.writer),
            branch="feat/writer",
            base_revision=self.git.base,
            writer_state="completed",
            task_active=False,
            process_active=False,
            lease_active=True,
            git_dirty=False,
            head_sha=self.git.base,
            ahead_commits=0,
            durable_followup_id="followup-1",
        )
        assessment = workspace.work_acquire.lane_closeout.assess(observation)
        self.assertEqual(assessment["closeout_state"], "blocked_with_durable_followup")
        self.assertFalse(assessment["lease_release_ready"])
        with workspace.work_acquire._lane_lock(lane["lane_id"]) as path:
            current = workspace.work_acquire._read_state(path)
            self.assertIsInstance(current, dict)
            current["terminal_closeout"] = {
                "schema_version": 1,
                "kind": "grabowski.work_lane_terminal_closeout",
                "closeout_state": assessment["closeout_state"],
                "assessment_sha256": assessment["assessment_sha256"],
                "expected_receipt_sha256": lane["receipt_sha256"],
                "assessment": assessment,
            }
            workspace.work_acquire._write_state(path, current)
        workspace.resources.release_resources(
            f"lane:{lane['lane_id']}", lane["inputs"]["resource_keys"]
        )

        evidence = workspace._terminal_lane_reconciliation_binding(manifest)

        self.assertFalse(evidence["valid"], evidence)
        self.assertIn("not resource-release-ready", evidence["error"])

    def test_terminal_lane_deferred_candidate_release_needs_durable_convergence(self) -> None:
        lane = self.lane_receipt(idempotency_key="terminal-lane-candidate-deferred")
        manifest = self.lane_manifest(lane)
        observation = workspace.work_acquire.lane_closeout.LaneCloseoutObservation(
            lane_id=lane["lane_id"],
            repository=str(self.git.repo),
            workspace=str(self.git.writer),
            branch="feat/writer",
            base_revision=self.git.base,
            writer_state="completed",
            task_active=False,
            process_active=False,
            lease_active=True,
            git_dirty=False,
            head_sha=self.git.base,
            candidate_id="a" * 64,
            adoption_receipt_sha256="b" * 64,
            adoption_commit_sha=self.git.base,
        )
        assessment = workspace.work_acquire.lane_closeout.assess(observation)
        self.assertEqual(assessment["closeout_state"], "candidate_adopted")
        self.assertTrue(assessment["lease_release_ready"])
        with workspace.work_acquire._lane_lock(lane["lane_id"]) as path:
            current = workspace.work_acquire._read_state(path)
            self.assertIsInstance(current, dict)
            current["terminal_closeout"] = {
                "schema_version": 1,
                "kind": "grabowski.work_lane_terminal_closeout",
                "closeout_state": assessment["closeout_state"],
                "assessment_sha256": assessment["assessment_sha256"],
                "expected_receipt_sha256": lane["receipt_sha256"],
                "assessment": assessment,
            }
            workspace.work_acquire._write_state(path, current)
        # Mere absence/expiry of the deferred owner leases is not durable
        # evidence that publication-side convergence completed.
        workspace.resources.release_resources(
            f"lane:{lane['lane_id']}", lane["inputs"]["resource_keys"]
        )

        evidence = workspace._terminal_lane_reconciliation_binding(manifest)

        self.assertFalse(evidence["valid"], evidence)
        self.assertIn("deferred resource release lacks durable convergence evidence", evidence["error"])

    def test_retention_post_state_threads_lane_owner_into_archive_verification(self) -> None:
        manifest = self.manifest()
        manifest["writer_worktree"] = str(self.root / "removed-writer")
        lane_owner = "lane:" + "a" * 32
        archive = {
            "cleaned_at_unix": 123,
            "cleanup_plan_id": "plan-1",
            "recovery_refs": [{"ref": "refs/test/recovery", "target": self.git.base}],
        }
        archive_post_state = {
            "checkout_archive": "1" * 64,
            "checkout_archive_manifest": "2" * 64,
            "checkout_recovery_refs": "3" * 64,
        }
        with (
            mock.patch.object(workspace.checkouts, "_load_archive", return_value=archive),
            mock.patch.object(
                workspace,
                "_workspace_archive_post_state",
                return_value=archive_post_state,
            ) as verify_archive,
            mock.patch.object(
                workspace.checkouts,
                "_verify_recovery_refs",
                return_value=[{"present": True}],
            ),
        ):
            result = workspace._workspace_retention_post_state(
                manifest, "archive-1", expected_owner=lane_owner
            )

        verify_archive.assert_called_once_with(
            manifest, "archive-1", expected_owner=lane_owner
        )
        self.assertEqual(
            result["checkout_archive_manifest"],
            archive_post_state["checkout_archive_manifest"],
        )

    def test_terminal_lane_deferred_candidate_release_accepts_durable_convergence(self) -> None:
        lane = self.lane_receipt(idempotency_key="terminal-lane-candidate-converged")
        manifest = self.lane_manifest(lane)
        observation = workspace.work_acquire.lane_closeout.LaneCloseoutObservation(
            lane_id=lane["lane_id"],
            repository=str(self.git.repo),
            workspace=str(self.git.writer),
            branch="feat/writer",
            base_revision=self.git.base,
            writer_state="completed",
            task_active=False,
            process_active=False,
            lease_active=True,
            git_dirty=False,
            head_sha=self.git.base,
            candidate_id="c" * 64,
            adoption_receipt_sha256="d" * 64,
            adoption_commit_sha=self.git.base,
        )
        assessment = workspace.work_acquire.lane_closeout.assess(observation)
        lifecycle = lane["worktree_receipt"]["lifecycle"]
        completed = workspace.checkouts._mark_checkout_completed_retained(
            checkout_key=str(lifecycle["checkout_key"]),
            owner_id=f"lane:{lane['lane_id']}",
            expected_head=self.git.base,
            expected_branch="feat/writer",
        )
        self.assertEqual("completed_retained", completed["phase"])
        terminal_physical_identity = (
            workspace.physical_checkout.capture_physical_checkout_identity(
                self.git.writer
            )
        )
        with workspace.work_acquire._lane_lock(lane["lane_id"]) as path:
            current = workspace.work_acquire._read_state(path)
            self.assertIsInstance(current, dict)
            current["terminal_closeout"] = {
                "schema_version": 1,
                "kind": "grabowski.work_lane_terminal_closeout",
                "closeout_state": assessment["closeout_state"],
                "assessment_sha256": assessment["assessment_sha256"],
                "expected_receipt_sha256": lane["receipt_sha256"],
                "assessment": assessment,
                "checkout_physical_identity": terminal_physical_identity,
            }
            workspace.work_acquire._write_state(path, current)
        workspace.resources.release_resources(
            f"lane:{lane['lane_id']}", lane["inputs"]["resource_keys"]
        )
        convergence = workspace.work_acquire.converge_terminal_resource_closeout(
            lane["lane_id"], expected_closeout_states={"candidate_adopted"}
        )
        self.assertFalse(convergence["replayed"])
        self.assertEqual(0, convergence["live_owner_lease_count"])
        self.assertIsInstance(convergence["resource_lease_closeout"], dict)

        evidence = workspace._terminal_lane_reconciliation_binding(manifest)

        self.assertTrue(evidence["valid"], evidence)
        self.assertEqual(evidence["source"], {"kind": "thread_focus", "id": "thread-1"})
        self.assertEqual(
            evidence["lifecycle_source"],
            {"kind": "thread_focus", "id": "thread-1"},
        )
        self.assertEqual(
            evidence["deferred_resource_closeout_evidence_sha256"],
            convergence["resource_lease_closeout"]["evidence_sha256"],
        )

    def test_terminal_lane_missing_checkout_is_historical_not_operationally_owned(self) -> None:
        lane = self.lane_receipt(idempotency_key="terminal-lane-missing-checkout")
        manifest = self.lane_manifest(lane)
        owner_id = f"lane:{lane['lane_id']}"
        close_receipt = signed_receipt(
            {
                "schema_version": 1,
                "workspace_id": manifest["workspace_id"],
                "state": "complete",
                "closure_outcome": "successful",
                "resources_released": False,
                "lane_resources_preserved": True,
                "workspace_resources_owned": False,
                "released_resource_keys": [],
                "remaining_resource_keys": sorted(lane["inputs"]["resource_keys"]),
                "checkout_lifecycle_decision": {
                    "selected_action": "preserve_lane_owned",
                    "ownership_satisfied": True,
                    "owner_id": owner_id,
                },
            }
        )
        manifest["close_receipt"] = close_receipt
        workspace._atomic_json(
            workspace._workspace_dir(manifest["workspace_id"])
            / "close-receipt.json",
            close_receipt,
        )
        workspace._write_manifest(manifest)
        self.terminalize_lane_no_change(lane, manifest)
        subprocess.run(
            [
                "git",
                "-C",
                str(self.git.repo),
                "worktree",
                "remove",
                "--force",
                str(self.git.writer),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertFalse(self.git.writer.exists())

        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
        ):
            cleanup_plan = workspace._workspace_cleanup_plan_data(
                workspace._manifest(manifest["workspace_id"])
            )

        self.assertTrue(cleanup_plan["closed"])
        self.assertTrue(cleanup_plan["already_absent"], cleanup_plan)
        self.assertFalse(cleanup_plan["eligible"])
        self.assertEqual(
            cleanup_plan["lifecycle_state"], "terminal_lane_historical_absent"
        )
        self.assertNotIn(
            "lane_owned_checkout_preserved",
            {item["code"] for item in cleanup_plan["blockers"]},
        )
        self.assertTrue(
            cleanup_plan["stale_reconciliation"]["terminal_lane_reconciliation"][
                "valid"
            ]
        )


    def test_stale_lane_backed_workspace_accepts_exact_terminal_lane_preimage(self) -> None:
        lane = self.lane_receipt(idempotency_key="stale-terminal-lane-exact")
        manifest = self.lane_manifest(lane)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        manifest["task_start_intents"] = {}
        workspace._write_manifest(manifest)
        terminal_lane = self.terminalize_lane_no_change(lane, manifest)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]

        stale = plan["stale_reconciliation"]
        self.assertTrue(stale["eligible"], stale)
        evidence = stale["terminal_lane_reconciliation"]
        self.assertTrue(evidence["valid"])
        self.assertEqual(evidence["expected_receipt_sha256"], lane["receipt_sha256"])
        self.assertEqual(evidence["terminal_receipt_sha256"], terminal_lane["receipt_sha256"])
        self.assertNotIn(
            "work_lane_owns_terminal_reconciliation",
            {item["code"] for item in stale["blockers"]},
        )

    def test_stale_lane_backed_workspace_reconcile_emits_valid_lane_close_contract(self) -> None:
        lane = self.lane_receipt(idempotency_key="stale-terminal-lane-reconcile")
        manifest = self.lane_manifest(lane)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        manifest["task_start_intents"] = {}
        workspace._write_manifest(manifest)
        terminal_lane = self.terminalize_lane_no_change(lane, manifest)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            result = workspace.grabowski_agent_workspace_reconcile_stale(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "mark-stale-workspace-abandoned",
            )
            replay = workspace.grabowski_agent_workspace_reconcile_stale(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "mark-stale-workspace-abandoned",
            )

        receipt = result["close_receipt"]
        self.assertFalse(receipt["resources_released"])
        self.assertTrue(receipt["lane_resources_preserved"])
        self.assertFalse(receipt["workspace_resources_owned"])
        self.assertEqual(receipt["released_resource_keys"], [])
        self.assertEqual(
            receipt["remaining_resource_keys"],
            sorted(manifest["resources"]["lease_keys"]),
        )
        decision = receipt["checkout_lifecycle_decision"]
        self.assertEqual(decision["selected_action"], "preserve_lane_owned")
        self.assertTrue(decision["ownership_satisfied"])
        self.assertEqual(decision["owner_id"], manifest["resources"]["owner_id"])
        self.assertEqual(decision["lane_id"], lane["lane_id"])
        self.assertEqual(
            decision["lane_receipt_sha256"], terminal_lane["receipt_sha256"]
        )
        self.assertEqual(
            decision["lane_preimage_receipt_sha256"], lane["receipt_sha256"]
        )
        persisted = workspace._manifest(manifest["workspace_id"])
        integrity = workspace._close_integrity_status(
            persisted, persisted["close_receipt"]
        )
        self.assertTrue(integrity["valid"], integrity)
        self.assertTrue(integrity["resource_close_contract_satisfied"])
        self.assertEqual(replay["state"], "already_closed")
        self.assertTrue(replay["idempotent"])

    def test_stale_lane_backed_workspace_reconcile_rejects_checkout_owner_mismatch(self) -> None:
        lane = self.lane_receipt(idempotency_key="stale-terminal-owner-mismatch")
        manifest = self.lane_manifest(lane)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        manifest["task_start_intents"] = {}
        manifest["checkout_lifecycle"]["owner_id"] = "lane:wrong-owner"
        workspace._write_manifest(manifest)
        self.terminalize_lane_no_change(lane, manifest)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "checkout lifecycle owner mismatches resources",
            ):
                workspace.grabowski_agent_workspace_reconcile_stale(
                    manifest["workspace_id"],
                    plan["plan_sha256"],
                    "mark-stale-workspace-abandoned",
                )

        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertIsNone(persisted.get("close_receipt"))
        self.assertFalse(
            (workspace._workspace_dir(manifest["workspace_id"]) / "close-receipt.json").exists()
        )

    def test_stale_lane_backed_workspace_rejects_terminal_lane_with_live_owner_leases(self) -> None:
        lane = self.lane_receipt(idempotency_key="stale-terminal-lane-live-resources")
        manifest = self.lane_manifest(lane)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        manifest["task_start_intents"] = {}
        workspace._write_manifest(manifest)
        self.terminalize_lane_no_change(lane, manifest, release_resources=False)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]

        evidence = plan["stale_reconciliation"]["terminal_lane_reconciliation"]
        self.assertFalse(evidence["valid"])
        self.assertIn("still has live resource leases", evidence["error"])
        self.assertFalse(plan["stale_reconciliation"]["eligible"])

    def test_stale_lane_backed_workspace_rejects_terminal_lane_preimage_mismatch(self) -> None:
        lane = self.lane_receipt(idempotency_key="stale-terminal-lane-mismatch")
        manifest = self.lane_manifest(lane)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        manifest["task_start_intents"] = {}
        workspace._write_manifest(manifest)
        self.terminalize_lane_no_change(
            lane, manifest, expected_receipt_sha256="0" * 64
        )

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]

        stale = plan["stale_reconciliation"]
        self.assertFalse(stale["eligible"])
        self.assertFalse(stale["terminal_lane_reconciliation"]["valid"])
        self.assertIn(
            "work_lane_owns_terminal_reconciliation",
            {item["code"] for item in stale["blockers"]},
        )

    def test_writer_checkout_lifecycle_binding_is_explicit_and_idempotent(self) -> None:
        manifest = self.manifest()
        fixed_now = 1_800_000_000
        with (
            mock.patch.object(workspace, "_now", return_value=fixed_now),
            mock.patch.object(workspace.checkouts, "_now", return_value=fixed_now),
        ):
            first = workspace._bind_writer_checkout_lifecycle(manifest)
            second = workspace._bind_writer_checkout_lifecycle(manifest)

        self.assertEqual(first["checkout_key"], second["checkout_key"])
        self.assertEqual(first["created_at_unix"], second["created_at_unix"])
        self.assertEqual(first["owner_id"], manifest["resources"]["owner_id"])
        self.assertEqual(
            first["task"],
            {
                "binding_kind": "thread_focus",
                "binding_id": "thread-1",
                "writer_task_id": None,
            },
        )
        self.assertIn(manifest["workspace_id"], first["purpose"])
        self.assertEqual(first["expected_head"], self.git.base)
        self.assertEqual(first["expected_branch"], "feat/writer")
        self.assertEqual(
            first["expires_at_unix"],
            fixed_now + workspace.WORKSPACE_CLEANUP_RETENTION_SECONDS,
        )
        self.assertFalse(first["automatic_cleanup_authorized"])
        stored = workspace.checkouts._retention_records([first["checkout_key"]])
        self.assertEqual(stored[first["checkout_key"]]["owner_id"], first["owner_id"])

    def test_failed_creation_releases_only_the_exact_lifecycle_version(self) -> None:
        manifest = self.manifest()
        fixed_now = 1_800_000_000
        with (
            mock.patch.object(workspace, "_now", return_value=fixed_now),
            mock.patch.object(workspace.checkouts, "_now", return_value=fixed_now),
        ):
            manifest["checkout_lifecycle"] = (
                workspace._bind_writer_checkout_lifecycle(manifest)
            )

        with mock.patch.object(workspace.os.path, "lexists", return_value=False):
            self.assertTrue(
                workspace._release_failed_workspace_checkout_lifecycle(manifest)
            )
        self.assertEqual(
            workspace.checkouts._retention_records(
                [manifest["checkout_lifecycle"]["checkout_key"]]
            ),
            {},
        )

    def test_failed_creation_does_not_delete_concurrently_updated_retention(self) -> None:
        manifest = self.manifest()
        fixed_now = 1_800_000_000
        with (
            mock.patch.object(workspace, "_now", return_value=fixed_now),
            mock.patch.object(workspace.checkouts, "_now", return_value=fixed_now),
        ):
            lifecycle = workspace._bind_writer_checkout_lifecycle(manifest)
        manifest["checkout_lifecycle"] = lifecycle
        with workspace.checkouts._database() as connection:
            connection.execute(
                "UPDATE retention SET updated_at_unix=? WHERE checkout_key=?",
                (lifecycle["updated_at_unix"] + 1, lifecycle["checkout_key"]),
            )
            connection.commit()

        with mock.patch.object(workspace.os.path, "lexists", return_value=False):
            self.assertFalse(
                workspace._release_failed_workspace_checkout_lifecycle(manifest)
            )
        stored = workspace.checkouts._retention_records([lifecycle["checkout_key"]])
        self.assertEqual(
            stored[lifecycle["checkout_key"]]["updated_at_unix"],
            lifecycle["updated_at_unix"] + 1,
        )

    def test_terminal_checkout_decision_retains_registered_checkout(self) -> None:
        manifest = self.manifest()
        fixed_now = 1_800_000_000
        with (
            mock.patch.object(workspace, "_now", return_value=fixed_now),
            mock.patch.object(workspace.checkouts, "_now", return_value=fixed_now),
        ):
            manifest["checkout_lifecycle"] = (
                workspace._bind_writer_checkout_lifecycle(manifest)
            )
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        decision = workspace._terminal_writer_checkout_decision(manifest, snapshot)

        self.assertEqual(decision["selected_action"], "retain")
        self.assertEqual(decision["checkout_key"], manifest["checkout_lifecycle"]["checkout_key"])
        self.assertFalse(decision["automatic_cleanup_authorized"])
        self.assertIn("permission_to_delete_checkout", decision["does_not_establish"])

    def test_terminal_checkout_decision_reports_legacy_unregistered_checkout(self) -> None:
        manifest = self.manifest()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        decision = workspace._terminal_writer_checkout_decision(manifest, snapshot)

        self.assertEqual(decision["state"], "unregistered")
        self.assertEqual(decision["selected_action"], "register_or_retain")
        self.assertFalse(decision["automatic_cleanup_authorized"])
        self.assertTrue(self.git.writer.exists())

    def test_public_create_rejects_missing_or_invalid_advisory_route_before_effects(self) -> None:
        for route_evidence in (None, [], "invalid"):
            with self.subTest(route_evidence=route_evidence):
                with mock.patch.object(
                    workspace.operator, "_require_operator_mutation"
                ) as mutation:
                    with self.assertRaisesRegex(
                        workspace.AgentWorkspaceError,
                        "schema-v2 advisory route evidence",
                    ):
                        workspace.grabowski_agent_workspace_create(
                            route_evidence=route_evidence,  # type: ignore[arg-type]
                            binding_kind="thread_focus",
                            binding_id="thread-direct-first-gate",
                            repository=str(self.git.repo),
                            expected_base_head=self.git.base,
                            writer_branch="feat/direct-first-gate",
                            writer_worktree=str(self.root / "direct-first-gate"),
                            allowed_paths=["src"],
                            writer_argv=["true"],
                            test_argv=["true"],
                            review_argv=["true"],
                            runtime_seconds=600,
                        )
                mutation.assert_not_called()
                self.assertFalse((self.root / "direct-first-gate").exists())

    def test_historical_schema2_v21_route_evidence_remains_readable(self) -> None:
        normalized = workspace._normalize_route_evidence(legacy_route_evidence_v21())
        self.assertEqual(normalized["status"], "verified")
        self.assertTrue(normalized["evidence_complete"])
        self.assertEqual(
            normalized["route_policy_version"],
            workspace.LEGACY_ROUTE_POLICY_VERSION_V21,
        )
        self.assertEqual(normalized["actual_route"], "full_workspace")

    def test_public_create_rejects_historical_schema2_authority_before_effects(self) -> None:
        with mock.patch.object(workspace.operator, "_require_operator_mutation") as mutation:
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError, "verified advisory contrast evidence"
            ):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=legacy_route_evidence_v21(),
                    binding_kind="thread_focus",
                    binding_id="thread-legacy-v21",
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/legacy-v21",
                    writer_worktree=str(self.root / "legacy-v21"),
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )
        mutation.assert_not_called()
        self.assertFalse((self.root / "legacy-v21").exists())

    def test_current_route_evidence_accepts_grok_as_an_advisory_external_agent(self) -> None:
        evidence = complete_route_evidence()
        evidence["input_facts"]["available_external_agents"] = ["grok"]
        decision = workspace._route_decision(evidence["input_facts"])
        recommendation = {
            "schema_version": 2,
            "route_policy_version": decision["route_policy_version"],
            "risk_tier": decision["risk_tier"],
            "score": decision["score"],
            "execution_mode": decision["execution_mode"],
            "input_facts": evidence["input_facts"],
            "external_candidates": decision["external_candidates"],
            "parallel_writer_pilot": decision["parallel_writer_pilot"],
        }
        evidence.update(
            {
                "route_policy_version": decision["route_policy_version"],
                "risk_tier": decision["risk_tier"],
                "parallel_writer_pilot": decision["parallel_writer_pilot"],
                "recommendation_id": workspace._sha256_json(recommendation),
                "score": decision["score"],
                "recommended_route": decision["execution_mode"],
                "external_candidates": decision["external_candidates"],
            }
        )
        normalized = workspace._normalize_route_evidence(evidence)
        self.assertEqual(normalized["status"], "verified")
        self.assertEqual(normalized["input_facts"]["available_external_agents"], ["grok"])

    def test_route_evidence_is_hash_bound_and_missing_evidence_fails_closed(self) -> None:
        normalized = workspace._normalize_route_evidence(complete_route_evidence())
        self.assertTrue(normalized["evidence_complete"])
        self.assertEqual(normalized["status"], "verified")
        missing = workspace._normalize_route_evidence(None)
        self.assertFalse(missing["evidence_complete"])
        tampered = complete_route_evidence()
        tampered["score"] += 1
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "policy replay"):
            workspace._normalize_route_evidence(tampered)
        forged = complete_route_evidence()
        forged["score"] = 0
        forged["recommended_route"] = "direct_operator"
        forged["recommendation_id"] = workspace._sha256_json({
            "schema_version": 2,
            "route_policy_version": forged["route_policy_version"],
            "risk_tier": forged["risk_tier"],
            "score": forged["score"],
            "execution_mode": forged["recommended_route"],
            "input_facts": forged["input_facts"],
            "external_candidates": forged["external_candidates"],
            "parallel_writer_pilot": forged["parallel_writer_pilot"],
        })
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "policy replay"):
            workspace._normalize_route_evidence(forged)
        deviated = complete_route_evidence()
        deviated["deviation_reason"] = None
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "deviation_reason"):
            workspace._normalize_route_evidence(deviated)


    def test_legacy_route_evidence_remains_readable_under_v2_policy(self) -> None:
        facts = {
            "task_kind": "code",
            "changed_file_estimate": 4,
            "expected_duration_minutes": 30,
            "novelty": "low",
            "risk_flags": [],
            "connector_instability": False,
            "parallel_work": False,
            "user_requested_external": False,
            "available_external_agents": [],
        }
        decision = workspace._route_decision_v1(facts)
        recommendation = {
            "schema_version": 1,
            "score": decision["score"],
            "execution_mode": decision["execution_mode"],
            "input_facts": facts,
            "external_candidates": decision["external_candidates"],
        }
        evidence = {
            "schema_version": 1,
            "recommendation_id": workspace._sha256_json(recommendation),
            "score": decision["score"],
            "recommended_route": decision["execution_mode"],
            "actual_route": decision["execution_mode"],
            "input_facts": facts,
            "external_candidates": decision["external_candidates"],
            "deviation_reason": None,
        }
        normalized = workspace._normalize_route_evidence(evidence)
        self.assertEqual(normalized["schema_version"], 1)
        self.assertEqual(normalized["recommended_route"], "full_workspace")
        self.assertNotIn("risk_tier", normalized)

    def test_close_blocks_new_workspace_without_route_evidence(self) -> None:
        manifest = self.manifest()
        manifest["route_evidence"] = workspace._normalize_route_evidence(None)
        collection = persist_collection(
            manifest,
            {
                "workspace_id": manifest["workspace_id"],
                "writer_head": manifest["expected_base_head"],
                "diff_sha256": "d" * 64,
                "expected_base_head": manifest["expected_base_head"],
                "writer_result": {"type": "patch", "sha256": "e" * 64},
            },
        )
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_collection_integrity_status", return_value={"valid": True}),
            mock.patch.object(workspace, "_append_workspace_event"),
            mock.patch.object(workspace, "_write_manifest"),
            mock.patch.object(workspace, "_git_snapshot") as snapshot,
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"],
                manifest["expected_base_head"],
                "d" * 64,
                collection["result_sha256"],
            )
        self.assertEqual(result["state"], "route_evidence_incomplete")
        self.assertEqual(result["recommended_next_action"], "recreate_with_route_evidence")
        snapshot.assert_not_called()

    def test_scope_overlap_is_rejected(self) -> None:
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "overlap"):
            workspace._normalize_create(
                binding_kind="thread_focus",
                binding_id="thread-1",
                repository=str(self.git.repo),
                expected_base_head=self.git.base,
                writer_branch="feat/new-writer",
                writer_worktree=str(self.root / "new-writer"),
                allowed_paths=["src"],
                forbidden_paths=["src/private"],
                writer_argv=["true"],
                test_argv=["true"],
                review_argv=["true"],
                runtime_seconds=600,
                memory_max_bytes=None,
                runner=workspace._run,
                binding_verifier=binding_evidence,
            )

    def test_existing_worktree_or_branch_collision_is_rejected_after_plan_normalization(self) -> None:
        self.git.add_writer()
        plan = workspace._normalize_create(
            binding_kind="thread_focus",
            binding_id="thread-1",
            repository=str(self.git.repo),
            expected_base_head=self.git.base,
            writer_branch="feat/writer",
            writer_worktree=str(self.git.writer),
            allowed_paths=["src"],
            forbidden_paths=[],
            writer_argv=["true"],
            test_argv=["true"],
            review_argv=["true"],
            runtime_seconds=600,
            memory_max_bytes=None,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "already exists"):
            workspace._validate_new_workspace_collisions(plan, workspace._run)

    def test_nested_role_commands_follow_operator_policy_and_reject_privilege_escalators(self) -> None:
        base = {
            "binding_kind": "thread_focus",
            "binding_id": "thread-command-policy",
            "repository": str(self.git.repo),
            "expected_base_head": self.git.base,
            "writer_branch": "feat/command-policy",
            "writer_worktree": str(self.root / "command-policy-writer"),
            "allowed_paths": ["src"],
            "forbidden_paths": [],
            "runtime_seconds": 600,
            "memory_max_bytes": None,
            "runner": workspace._run,
            "binding_verifier": binding_evidence,
        }
        for field in ("writer_argv", "test_argv", "review_argv"):
            for escalator in ("sudo", "su", "pkexec", "doas"):
                commands = {
                    "writer_argv": ["true"],
                    "test_argv": ["true"],
                    "review_argv": ["true"],
                }
                commands[field] = [f"/usr/bin/{escalator}", "true"]
                with self.subTest(field=field, escalator=escalator):
                    with self.assertRaises(workspace.AgentWorkspaceError) as raised:
                        workspace._normalize_create(**base, **commands)
                    message = str(raised.exception)
                    self.assertIn(field, message)
                    self.assertIn(escalator, message)

        trusted_owner_commands = {
            "writer_argv": ["/usr/bin/sudo", "true"],
            "test_argv": ["true"],
            "review_argv": ["true"],
        }
        with mock.patch.object(
            workspace.operator,
            "_validate_argv",
            side_effect=lambda argv, cwd=None: list(argv),
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "writer_argv may not invoke privilege escalator sudo",
            ):
                workspace._normalize_create(**base, **trusted_owner_commands)

        for command in (
            ["/usr/bin/env", "-i", "/usr/bin/sudo", "true"],
            ["/usr/bin/bash", "-lc", "sudo true"],
            ["/usr/bin/timeout", "30", "/usr/bin/pkexec", "true"],
        ):
            with self.subTest(command=command):
                with mock.patch.object(
                    workspace.operator,
                    "_validate_argv",
                    side_effect=lambda argv, cwd=None: list(argv),
                ):
                    with self.assertRaisesRegex(
                        workspace.AgentWorkspaceError,
                        "may not invoke privilege escalator",
                    ):
                        workspace._role_argv(command, "writer_argv", cwd=self.git.repo)

        with mock.patch.object(
            workspace.operator,
            "_validate_argv",
            side_effect=PermissionError("policy denied nested command"),
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "writer_argv violates the operator command policy",
            ):
                workspace._normalize_create(
                    **base,
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                )

    def test_snapshot_reports_scope_violation_and_dirty_state(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "tests" / "test_app.py").write_text("def test_bad(): assert False\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        self.assertTrue(snapshot["dirty"])
        self.assertFalse(snapshot["scope_passed"])
        self.assertEqual(snapshot["scope_violations"][0]["reason"], "outside_allowed_paths")

    def test_snapshot_hash_is_stable_and_changes_with_content(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        first = workspace._git_snapshot(manifest, workspace._run)
        second = workspace._git_snapshot(manifest, workspace._run)
        self.assertEqual(first["diff_sha256"], second["diff_sha256"])
        (self.git.writer / "src" / "app.py").write_text("value = 3\n", encoding="utf-8")
        third = workspace._git_snapshot(manifest, workspace._run)
        self.assertNotEqual(first["diff_sha256"], third["diff_sha256"])

    def test_base_drift_is_visible_and_blocks_collect(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 2\n", encoding="utf-8")
        (self.git.repo / "src" / "main.py").write_text("main = True\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.git.repo, check=True)
        subprocess.run(["git", "commit", "-m", "main drift"], cwd=self.git.repo, check=True, stdout=subprocess.PIPE)
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "base_drift")
        self.assertTrue(result["snapshot"]["base_drift"])

    def _force_git234_merge_probe(self, cwd: Path, argv: list[str]) -> dict:
        if argv[:3] == ["git", "merge-tree", "--write-tree"]:
            return {
                "returncode": 128,
                "stdout": "",
                "stderr": "fatal: unknown rev --write-tree\n",
            }
        return workspace._run(cwd, argv)

    def _repository_probe_identity(self) -> dict:
        git_dir = Path(run(self.git.repo, "git", "rev-parse", "--git-common-dir"))
        if not git_dir.is_absolute():
            git_dir = (self.git.repo / git_dir).resolve()
        index = git_dir / "index"
        objects = git_dir / "objects"
        return {
            "head": run(self.git.repo, "git", "rev-parse", "HEAD"),
            "refs": run(
                self.git.repo,
                "git",
                "for-each-ref",
                "--format=%(refname) %(objectname)",
            ),
            "repo_status": run(
                self.git.repo, "git", "status", "--porcelain=v1", "--untracked-files=all"
            ),
            "writer_status": run(
                self.git.writer,
                "git",
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
            ),
            "index_sha256": (
                workspace.hashlib.sha256(index.read_bytes()).hexdigest()
                if index.is_file()
                else None
            ),
            "objects": sorted(
                str(path.relative_to(objects))
                for path in objects.rglob("*")
                if path.is_file()
            ),
        }

    def test_git234_fallback_reports_clean_without_source_mutation(self) -> None:
        manifest = self.manifest()
        writer_head = self.git.commit_writer(
            "src/app.py", "writer = True\nvalue = 1\n"
        )
        (self.git.repo / "src" / "main.py").write_text(
            "main = True\n", encoding="utf-8"
        )
        subprocess.run(["git", "add", "."], cwd=self.git.repo, check=True)
        subprocess.run(
            ["git", "commit", "-m", "main drift"],
            cwd=self.git.repo,
            check=True,
            stdout=subprocess.PIPE,
        )
        canonical_head = run(self.git.repo, "git", "rev-parse", "HEAD")
        before = self._repository_probe_identity()
        probe = workspace._integration_probe(
            self.git.repo,
            canonical_head,
            writer_head,
            self._force_git234_merge_probe,
        )
        after = self._repository_probe_identity()
        self.assertEqual(probe["status"], "clean")
        self.assertFalse(probe["conflicting"])
        self.assertEqual(probe["mode"], "merge-recursive-isolated-v1")
        self.assertEqual(
            probe["fallback_reason"], "merge_tree_write_tree_unavailable"
        )
        self.assertEqual(before, after)
        snapshot = workspace._git_snapshot(
            manifest, self._force_git234_merge_probe
        )
        self.assertEqual(snapshot["integration_probe"]["status"], "clean")

    def test_git234_fallback_reports_content_conflict_from_unmerged_index(self) -> None:
        self.manifest()
        writer_head = self.git.commit_writer("src/app.py", "writer = True\n")
        (self.git.repo / "src" / "app.py").write_text(
            "main = True\n", encoding="utf-8"
        )
        subprocess.run(["git", "add", "."], cwd=self.git.repo, check=True)
        subprocess.run(
            ["git", "commit", "-m", "main conflict"],
            cwd=self.git.repo,
            check=True,
            stdout=subprocess.PIPE,
        )
        canonical_head = run(self.git.repo, "git", "rev-parse", "HEAD")
        before = self._repository_probe_identity()
        probe = workspace._integration_probe(
            self.git.repo,
            canonical_head,
            writer_head,
            self._force_git234_merge_probe,
        )
        after = self._repository_probe_identity()
        self.assertEqual(probe["status"], "conflicting")
        self.assertTrue(probe["conflicting"])
        self.assertEqual(probe["unmerged_paths"], ["src/app.py"])
        self.assertGreaterEqual(probe["unmerged_path_count"], 1)
        self.assertEqual(before, after)

    def test_git234_fallback_reports_modify_delete_conflict(self) -> None:
        self.manifest()
        writer_head = self.git.commit_writer("src/app.py", "writer = True\n")
        (self.git.repo / "src" / "app.py").unlink()
        subprocess.run(["git", "add", "-A"], cwd=self.git.repo, check=True)
        subprocess.run(
            ["git", "commit", "-m", "main delete"],
            cwd=self.git.repo,
            check=True,
            stdout=subprocess.PIPE,
        )
        canonical_head = run(self.git.repo, "git", "rev-parse", "HEAD")
        probe = workspace._integration_probe(
            self.git.repo,
            canonical_head,
            writer_head,
            self._force_git234_merge_probe,
        )
        self.assertEqual(probe["status"], "conflicting")
        self.assertTrue(probe["conflicting"])
        self.assertEqual(probe["unmerged_paths"], ["src/app.py"])

    def test_missing_object_is_error_not_conflict(self) -> None:
        self.manifest()
        canonical_head = run(self.git.repo, "git", "rev-parse", "HEAD")
        probe = workspace._integration_probe(
            self.git.repo,
            canonical_head,
            "f" * 40,
            self._force_git234_merge_probe,
        )
        self.assertEqual(probe["status"], "error")
        self.assertIsNone(probe["conflicting"])
        self.assertEqual(probe["stage"], "merge_base")

    def test_modern_probe_internal_error_does_not_fall_back_or_claim_conflict(self) -> None:
        self.manifest()
        canonical_head = run(self.git.repo, "git", "rev-parse", "HEAD")

        def runner(cwd: Path, argv: list[str]) -> dict:
            if argv[:3] == ["git", "merge-tree", "--write-tree"]:
                return {
                    "returncode": 2,
                    "stdout": "",
                    "stderr": "fatal: internal merge failure",
                }
            return workspace._run(cwd, argv)

        probe = workspace._integration_probe(
            self.git.repo, canonical_head, self.git.base, runner
        )
        self.assertEqual(probe["status"], "error")
        self.assertIsNone(probe["conflicting"])
        self.assertEqual(probe["stage"], "modern_probe")
        self.assertNotIn("fallback_reason", probe)

    def test_newer_merge_tree_and_git234_fallback_are_semantically_consistent(self) -> None:
        self.manifest()
        writer_head = self.git.commit_writer("src/app.py", "writer = True\n")
        (self.git.repo / "src" / "app.py").write_text(
            "main = True\n", encoding="utf-8"
        )
        subprocess.run(["git", "add", "."], cwd=self.git.repo, check=True)
        subprocess.run(
            ["git", "commit", "-m", "main conflict"],
            cwd=self.git.repo,
            check=True,
            stdout=subprocess.PIPE,
        )
        canonical_head = run(self.git.repo, "git", "rev-parse", "HEAD")
        modern = workspace._integration_probe(
            self.git.repo, canonical_head, writer_head, workspace._run
        )
        if modern["mode"] != "merge-tree-write-tree-isolated-v1":
            self.skipTest("installed Git does not provide merge-tree --write-tree")
        fallback = workspace._integration_probe(
            self.git.repo,
            canonical_head,
            writer_head,
            self._force_git234_merge_probe,
        )
        self.assertEqual(modern["status"], fallback["status"])
        self.assertEqual(modern["conflicting"], fallback["conflicting"])

    def test_pane_end_does_not_establish_success(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
        ):
            status = workspace._status_data(manifest)
        self.assertFalse(status["tmux"]["live"])
        self.assertFalse(status["tmux"]["establishes_success"])
        self.assertFalse(status["success_ready"])

    def test_collect_running_writer_is_blocked_without_starting_checks(self) -> None:
        manifest = self.manifest()
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "running", "terminal": False}),
            mock.patch.object(workspace, "_start_role_task") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_running")
        start.assert_not_called()

    def test_unknown_writer_runs_reconcile_check(self) -> None:
        manifest = self.manifest()
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "outcome_unknown", "terminal": True}),
            mock.patch.object(workspace.tasks, "grabowski_task_reconcile_check", return_value={"decision": "inspect"}) as reconcile,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        reconcile.assert_called_once_with("writer-task")
        self.assertEqual(result["state"], "writer_outcome_unknown")
        self.assertEqual(result["reconcile"]["decision"], "inspect")

    def test_dirty_collect_materializes_patch_and_starts_read_only_checks(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        task_values = iter([{"task_id": "tests-task"}, {"task_id": "review-task"}])
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_start_role_task", side_effect=lambda *_: next(task_values)) as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "collecting")
        self.assertEqual(start.call_count, 2)
        frozen = workspace._manifest(manifest["workspace_id"])["frozen_writer"]
        self.assertTrue(frozen["dirty"])
        self.assertEqual(frozen["writer_result"]["type"], "patch")
        self.assertTrue(workspace._verify_patch_artifact(frozen["writer_result"]))
        self.assertTrue(self.git.writer.exists())

    def test_controller_self_review_waits_without_launching_negative_role(self) -> None:
        manifest = self.manifest()
        manifest["commands"]["review"] = list(
            workspace.CONTROLLER_SELF_REVIEW_PENDING_ARGV
        )
        workspace._write_manifest(manifest)
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\\n", encoding="utf-8"
        )
        role_starts = []
        def start_role(_manifest, role, _snapshot):
            role_starts.append(role)
            return {"task_id": f"{role}-task"}
        with (
            mock.patch.object(
                workspace, "_task_public",
                return_value={"task_id": "writer-task", "state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_start_role_task", side_effect=start_role),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "controller_self_review_pending")
        self.assertEqual(result["receipt_status"], "passed")
        self.assertRegex(result["candidate_id"], r"^[a-f0-9]{64}$")
        self.assertEqual(role_starts, ["tests"])
        saved = workspace._manifest(manifest["workspace_id"])
        self.assertIsNone(saved["tasks"]["review"])
        self.assertTrue(saved["frozen_writer"]["dirty"])

    def test_dirty_grok_role_argv_binds_exact_frozen_patch_with_untracked_files(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        (self.git.writer / "src" / "new.py").write_text("untracked = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": writer_result,
        }

        argv = workspace._role_task_argv(
            manifest,
            "review",
            snapshot["writer_head"],
            snapshot["diff_sha256"],
            True,
            command=["grok", "--model", "grok-4.6", "review this"],
        )

        self.assertEqual(
            argv[argv.index("--review-input-root") + 1], str(workspace._ensure_root())
        )
        self.assertEqual(
            argv[argv.index("--review-input-path") + 1], writer_result["path"]
        )
        self.assertEqual(
            argv[argv.index("--review-input-sha256") + 1], writer_result["sha256"]
        )
        patch = Path(writer_result["path"]).read_bytes()
        self.assertIn(b"dirty = True", patch)
        self.assertIn(b"new.py", patch)
        self.assertIn(b"untracked = True", patch)

        clean_argv = workspace._role_task_argv(
            manifest,
            "review",
            snapshot["writer_head"],
            snapshot["diff_sha256"],
            False,
            command=["grok", "--model", "grok-4.6", "review this"],
        )
        self.assertNotIn("--review-input-root", clean_argv)
        self.assertNotIn("--review-input-path", clean_argv)
        self.assertNotIn("--review-input-sha256", clean_argv)

        Path(writer_result["path"]).write_text("tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "exact verified frozen writer patch"
        ):
            workspace._role_task_argv(
                manifest,
                "review",
                snapshot["writer_head"],
                snapshot["diff_sha256"],
                True,
                command=["grok", "--model", "grok-4.6", "review this"],
            )

    def test_dirty_claude_role_argv_binds_verified_frozen_patch(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": writer_result,
        }
        routes = (
            ["claude", "--model", "claude-opus-5-5", "--effort", "high",
             "--permission-mode", "plan", "Review the frozen change"],
            ["claude", "-p", "--safe-mode", "--permission-mode", "plan",
             "--model", "claude-fable-5", "--effort", "high", "Review the frozen change"],
        )
        for command in routes:
            with self.subTest(command=command):
                argv = workspace._role_task_argv(
                    manifest, "review", snapshot["writer_head"],
                    snapshot["diff_sha256"], True, command=command,
                )
                self.assertEqual(
                    argv[argv.index("--review-input-root") + 1],
                    str(workspace._ensure_root()),
                )
                self.assertEqual(
                    argv[argv.index("--review-input-path") + 1],
                    writer_result["path"],
                )
                self.assertEqual(
                    argv[argv.index("--review-input-sha256") + 1],
                    writer_result["sha256"],
                )
                clean = workspace._role_task_argv(
                    manifest, "review", snapshot["writer_head"],
                    snapshot["diff_sha256"], False, command=command,
                )
                self.assertNotIn("--review-input-path", clean)
        Path(writer_result["path"]).write_text("tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "exact verified frozen writer patch"
        ):
            workspace._role_task_argv(
                manifest, "review", snapshot["writer_head"],
                snapshot["diff_sha256"], True, command=routes[0],
            )

    def test_writer_commit_is_rejected_as_unbound_result(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_start_role_task") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_head_changed")
        start.assert_not_called()

    def test_lane_backed_writer_commit_drift_is_rejected_before_collection(self) -> None:
        lane = self.lane_receipt(idempotency_key="lane-writer-commit-drift")
        manifest = self.lane_manifest(lane)
        self.git.commit_writer()

        with (
            mock.patch.object(workspace, "_task_public") as task_public,
            mock.patch.object(workspace, "_start_role_task") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "live work lane checkout drifted from its receipt",
            ),
        ):
            workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])

        task_public.assert_not_called()
        start.assert_not_called()
        observed = workspace._manifest(manifest["workspace_id"])
        self.assertIsNone(observed["collection"])
        self.assertNotIn("frozen_writer", observed)


    def test_collect_rejects_writer_change_after_freeze(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 3\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": True,
            "writer_result": writer_result,
        }
        workspace._write_manifest(manifest)
        (self.git.writer / "src" / "app.py").write_text("value = 4\n", encoding="utf-8")
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_changed_after_freeze")


    def test_complete_collection_is_head_and_diff_bound(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 5\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": workspace._materialize_writer_patch(manifest, snapshot, workspace._run),
        }
        workspace._write_manifest(manifest)
        tests_receipt = signed_role_receipt("tests", manifest, snapshot)
        review_receipt = signed_role_receipt("review", manifest, snapshot)
        workspace._atomic_json(workspace._role_receipt_path(manifest, "tests"), tests_receipt)
        workspace._atomic_json(workspace._role_receipt_path(manifest, "review"), review_receipt)
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "complete")
        self.assertEqual(result["result"]["writer_head"], snapshot["writer_head"])
        self.assertEqual(result["result"]["diff_sha256"], snapshot["diff_sha256"])
        self.assertRegex(result["result"]["result_sha256"], workspace.SHA256_RE)
        self.assertFalse(result["result"]["tmux_establishes_success"])

    def test_status_success_requires_completed_writer_task(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        persist_collection(manifest, {
            "writer_head": snapshot["writer_head"], "diff_sha256": snapshot["diff_sha256"],
            "tests": {"status": "passed"},
            "review": {"status": "passed", "verdict": "PASS", "findings": []},
        })

        def task_state(task_id, *, read_only=False):
            self.assertTrue(read_only)
            state = "failed" if task_id == "writer-task" else "completed"
            return {"task_id": task_id, "state": state, "terminal": True}

        with (
            mock.patch.object(workspace, "_task_public", side_effect=task_state),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        self.assertTrue(status["closeable"])
        self.assertFalse(status["success_ready"])

    def test_status_and_closeability_block_open_or_invalid_role_start_intents(self) -> None:
        manifest = self.manifest()
        manifest["task_start_intents"] = {
            "review": {
                "role": "review",
                "task_argv_sha256": "a" * 64,
            }
        }
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        self.assertFalse(status["closeable"])
        self.assertFalse(status["success_ready"])
        self.assertTrue(status["role_start_reconcile_required"])

        manifest["task_start_intents"] = []
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            invalid = workspace._status_data(manifest)
        self.assertFalse(invalid["closeable"])
        self.assertTrue(invalid["role_start_reconcile_required"])

    def test_status_success_requires_passing_review_process(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        persist_collection(manifest, {
            "writer_head": snapshot["writer_head"], "diff_sha256": snapshot["diff_sha256"],
            "tests": {"status": "passed"},
            "review": {"status": "failed", "verdict": "PASS", "findings": []},
        })
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        self.assertTrue(status["closeable"])
        self.assertFalse(status["success_ready"])

    def test_attach_only_returns_existing_session_command(self) -> None:
        manifest = self.manifest()
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            result = workspace.grabowski_agent_workspace_attach(manifest["workspace_id"])
        self.assertEqual(result["attach_argv"][-2:], ["-t", manifest["session_name"]])
        self.assertFalse(result["creates_state"])

    def test_close_blocks_active_tasks(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(manifest, {
            "writer_head": snapshot["writer_head"], "diff_sha256": snapshot["diff_sha256"],
        })
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "running", "terminal": False}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"], snapshot["writer_head"], snapshot["diff_sha256"], collection["result_sha256"]
            )
        self.assertEqual(result["state"], "active_tasks")
        self.assertTrue(self.git.writer.exists())

    def test_close_preserves_branch_and_worktree_and_writes_receipt(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(manifest, {
            "writer_head": snapshot["writer_head"], "diff_sha256": snapshot["diff_sha256"],
        })
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_result", return_value={"returncode": 0, "stdout": "", "stderr": ""}) as tmux,
            mock.patch.object(
                workspace.resources,
                "release_resources",
                return_value={
                    "released": [
                        {"resource_key": key}
                        for key in manifest["resources"]["lease_keys"]
                    ]
                },
            ),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"], snapshot["writer_head"], snapshot["diff_sha256"], collection["result_sha256"]
            )
        receipt = result["close_receipt"]
        self.assertTrue(receipt["worktree_preserved"])
        self.assertTrue(receipt["branch_preserved"])
        self.assertTrue(receipt["no_unsecured_changes_discarded"])
        self.assertEqual(receipt["state"], "complete")
        self.assertTrue(self.git.writer.exists())
        self.assertEqual(run(self.git.writer, "git", "branch", "--show-current"), "feat/writer")
        tmux.assert_called_with(["kill-session", "-t", manifest["session_name"]])
        self.assertTrue((self.state / manifest["workspace_id"] / "close-receipt.json").is_file())

    def test_close_persists_and_blocks_unverified_remaining_resource_leases(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(
            manifest,
            {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
            },
        )
        expected_keys = list(manifest["resources"]["lease_keys"])
        remaining_key = expected_keys[-1]
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(
                workspace.resources,
                "release_resources",
                return_value={"released": [{"resource_key": expected_keys[0]}]},
            ),
            mock.patch.object(
                workspace.resources,
                "list_resources",
                return_value=[{"resource_key": remaining_key}],
            ),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError,
                "resource release incomplete",
            ):
                workspace.grabowski_agent_workspace_close(
                    manifest["workspace_id"],
                    snapshot["writer_head"],
                    snapshot["diff_sha256"],
                    collection["result_sha256"],
                )
        persisted = workspace._load_json(
            self.state / manifest["workspace_id"] / "close-receipt.json"
        )
        self.assertEqual(persisted["state"], "resource_release_incomplete")
        self.assertFalse(persisted["resources_released"])
        self.assertEqual(persisted["remaining_resource_keys"], [remaining_key])
        self.assertIsNone(workspace._manifest(manifest["workspace_id"])["close_receipt"])

    def test_close_accepts_verified_absence_after_release_receipt_error(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(
            manifest,
            {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
            },
        )
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(
                workspace.resources,
                "release_resources",
                side_effect=RuntimeError("release response lost"),
            ),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"],
                snapshot["writer_head"],
                snapshot["diff_sha256"],
                collection["result_sha256"],
            )
        receipt = result["close_receipt"]
        self.assertTrue(receipt["resources_released"])
        self.assertEqual(receipt["remaining_resource_keys"], [])
        self.assertIn("release response lost", receipt["resource_release_error"])

    def test_read_only_role_sandbox_has_no_writable_repo_bind(self) -> None:
        argv = role.sandbox_argv(self.git.repo, ["python3", "-c", "print('ok')"])
        self.assertIn("--ro-bind", argv)
        self.assertNotIn("--bind", argv)
        self.assertEqual(argv[argv.index("--chdir") + 1], str(self.git.repo))
        workspace_bind = [
            index for index, item in enumerate(argv)
            if item == "--ro-bind" and index + 2 < len(argv) and argv[index + 2] == str(self.git.repo)
        ]
        self.assertEqual(len(workspace_bind), 1)
        self.assertNotIn(str(Path.home()), argv)
        self.assertIn("--cap-drop", argv)
        self.assertNotIn("--unshare-net", argv)

    def test_sandbox_binds_resolver_from_resolved_regular_file(self) -> None:
        resolver = Path("/etc/resolv.conf")
        try:
            resolved = resolver.resolve(strict=True)
        except OSError:
            self.skipTest("host has no resolv.conf")
        self.assertTrue(resolved.is_file())

        argv = sandbox.minimal_sandbox_argv(
            workspace=self.git.repo,
            command=["/usr/bin/python3", "-c", "print('ok')"],
            workspace_writable=False,
        )
        read_only_bindings = [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv)
            if item == "--ro-bind"
        ]
        self.assertIn((str(resolved), str(resolver)), read_only_bindings)

    def test_fixed_system_file_bind_follows_symlink_to_regular_file(self) -> None:
        resolver = self.root / "resolver"
        resolver.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
        link = self.root / "resolv.conf"
        link.symlink_to(resolver)
        arguments: list[str] = []

        sandbox._bind_fixed_system_file(arguments, str(link), "/etc/resolv.conf")

        self.assertEqual(
            arguments,
            ["--ro-bind", str(resolver.resolve(strict=True)), "/etc/resolv.conf"],
        )

    def test_fixed_system_file_bind_skips_relative_dangling_and_directory(self) -> None:
        dangling = self.root / "dangling-resolver"
        dangling.symlink_to(self.root / "missing-resolver")
        directory = self.root / "resolver-directory"
        directory.mkdir()
        arguments: list[str] = []

        sandbox._bind_fixed_system_file(arguments, "relative-resolver", "/etc/resolv.conf")
        sandbox._bind_fixed_system_file(arguments, str(dangling), "/etc/resolv.conf")
        sandbox._bind_fixed_system_file(arguments, str(directory), "/etc/resolv.conf")

        self.assertEqual(arguments, [])

    def _write_adler_lane_receipt(
        self, lane_root: Path, lane_id: str, worktree: Path
    ) -> dict[str, dict[str, object]]:
        lane_root.mkdir(parents=True, mode=0o700)
        target_path = str(worktree.resolve())
        repo = target_path
        branch = "feat/adler-test"
        owner = f"lane:{lane_id}"
        resource_keys = [
            f"path:{target_path}",
            f"repo:{repo}:branch:{branch}",
        ]
        inputs = {
            "controller": {"actor": "chatgpt", "role": "controller"},
            "lane_id": lane_id,
            "lease_owner_id": owner,
            "repo": repo,
            "branch": branch,
            "resource_keys": resource_keys,
            "target_path": target_path,
        }
        receipt = {
            "kind": "grabowski.work_lane",
            "schema_version": 1,
            "lane_id": lane_id,
            "state": "ready",
            "terminal_closeout": None,
            "inputs": inputs,
            "inputs_sha256": sandbox._json_sha256(inputs),
        }
        receipt["receipt_sha256"] = sandbox._json_sha256(receipt)
        path = lane_root / f"{lane_id}.json"
        path.write_text(json.dumps(receipt), encoding="utf-8")
        path.chmod(0o600)
        return {
            key: {"resource_key": key, "owner_id": owner}
            for key in resource_keys
        }

    def test_native_advice_binding_exists_before_first_message_without_adler(self) -> None:
        lane_id = "b" * 32
        lane_root = self.root / "native-advice-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, self.git.repo)
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(os.environ, {"GRABOWSKI_WORK_LANE_ROOT": str(lane_root)}),
        ):
            bindings = sandbox._native_advice_sandbox_binding(self.git.repo.resolve())
            target = lane_root / f"{lane_id}.advice"
            self.assertEqual(bindings, ((target.resolve(), Path("/tmp/grabowski-advice")),))
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assertEqual(list(target.iterdir()), [])
            (target / "note.md").write_text("new context", encoding="utf-8")
            self.assertEqual(sandbox._native_advice_sandbox_binding(self.git.repo.resolve()), bindings)
            self.assertFalse((self.git.repo / ".adler").exists())

    def test_native_checkpoint_follows_replacement_and_keeps_origins_separate(self) -> None:
        lane_id = "2" * 32
        worktree = self.root / "linked"
        worktree.mkdir()
        (worktree / ".git").write_text("gitdir: test")
        lanes = self.root / "lanes"
        live = self._write_adler_lane_receipt(lanes, lane_id, worktree)
        state = self.root / "observer"
        inbox = state / "worktree-inboxes"
        inbox.mkdir(parents=True, mode=0o700)
        target = inbox / (lane_id + ".json")
        pointer = worktree / ".adler" / "inbox.json"
        pointer.parent.mkdir(mode=0o700)
        pointer.symlink_to(target)
        item = {"finding_id": "ga-test", "target_lane_id": lane_id,
                "checkpoint": "1" * 40, "summary": "first"}
        record = {"worktree": str(worktree), "lane_id": lane_id,
                  "contract": "adler-worktree-inbox-v1", "checkpoint": item["checkpoint"],
                  "writer_identity": "grosser-adler-observer-v1", "findings": [item]}

        def publish():
            tmp = inbox / "next"
            tmp.write_text(json.dumps(record))
            tmp.chmod(0o600)
            tmp.replace(target)

        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(os.environ, {"GRABOWSKI_WORK_LANE_ROOT": str(lanes),
                                         "GROSSER_ADLER_STATE_ROOT": str(state)}),
        ):
            checkpoint = sandbox.lane_advice_checkpoint
            self.assertEqual(checkpoint(worktree)["adler"], {"status": "unknown"})
            publish()
            directory, dest = sandbox._native_advice_sandbox_binding(worktree)[0]
            self.assertEqual(str(dest), "/tmp/grabowski-advice")
            view = directory / "adler-checkpoint.json"
            initial = directory.stat().st_ino
            note = directory / "adler.md"
            note.write_text("observer impersonation")
            note.chmod(0o600)
            (directory / "foreign.md").symlink_to(target)
            os.mkfifo(directory / "pipe.md", mode=0o600)
            with view.open() as pinned:
                item["summary"] = "second"
                publish()
                answer = checkpoint(worktree)
                self.assertEqual(json.load(pinned)["adler"]["findings"][0]["summary"], "first")
                self.assertEqual(json.loads(view.read_text())["adler"], answer["adler"])
                self.assertEqual(answer["adler"]["findings"][0]["summary"], "second")
                self.assertEqual(directory.stat().st_ino, initial)
                self.assertEqual([x["name"] for x in answer["controller_notes"]], ["adler.md"])
                self.assertTrue(answer["notes_incomplete"])
            import fcntl
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(sandbox._native_advice_sandbox_binding(worktree), ((directory, dest),))
                current = checkpoint(worktree)
                self.assertEqual(current["adler"], {"status": "unknown"})
                self.assertEqual(current["controller_notes"], answer["controller_notes"])
                with mock.patch.object(sandbox, "_lane_advice_directory",
                                       side_effect=[(lane_id, directory), None]):
                    self.assertEqual(sandbox._native_advice_sandbox_binding(worktree), ())
            finally:
                os.close(fd)
            for n in range(6):
                new = directory / f"{n}.md"
                new.write_text(str(n))
                new.chmod(0o600)
                os.utime(new, (100 + n, 100 + n))
            recent = checkpoint(worktree)
            self.assertTrue(recent["notes_truncated"])
            self.assertIn("5.md", [entry["name"] for entry in recent["controller_notes"]])
            os.link(target, inbox / "alias")
            self.assertEqual(checkpoint(worktree)["adler"], {"status": "unknown"})
            for field, invalid in (("target_lane_id", "3" * 32), ("checkpoint", "2" * 40)):
                original = item[field]
                item[field] = invalid
                publish()
                self.assertEqual(checkpoint(worktree)["adler"], {"status": "unknown"})
                item[field] = original
            publish()
            target.chmod(0o644)
            self.assertEqual(checkpoint(worktree)["adler"], {"status": "unknown"})
            target.chmod(0o600)
            view.unlink()
            view.symlink_to(note)
            self.assertTrue(checkpoint(worktree)["refresh_failed"])
            self.assertEqual(note.read_text(), "observer impersonation")
            view.unlink()
            self.assertIsNone(checkpoint(worktree, expected_lane="4" * 32))
            live[f"path:{worktree}"]["owner_id"] = "lane:" + "5" * 32
            self.assertIsNone(checkpoint(worktree))
            self.assertFalse(view.exists())
            live[f"path:{worktree}"]["owner_id"] = "lane:" + lane_id
            path = lanes / (lane_id + ".json")
            receipt = json.loads(path.read_text())
            receipt["inputs"]["controller"]["actor"] = "other"
            receipt["inputs_sha256"] = sandbox._json_sha256(receipt["inputs"])
            del receipt["receipt_sha256"]
            receipt["receipt_sha256"] = sandbox._json_sha256(receipt)
            path.write_text(json.dumps(receipt))
            self.assertIsNone(checkpoint(worktree))
            self.assertFalse(view.exists())

    def test_native_advice_rejects_foreign_or_unsafe_lane(self) -> None:
        lane_id = "c" * 32
        lane_root = self.root / "native-advice-unsafe-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, self.git.repo)
        target = lane_root / f"{lane_id}.advice"
        foreign = self.root / "foreign-advice"
        foreign.mkdir(mode=0o700)
        target.symlink_to(foreign, target_is_directory=True)
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(os.environ, {"GRABOWSKI_WORK_LANE_ROOT": str(lane_root)}),
        ):
            self.assertEqual(sandbox._native_advice_sandbox_binding(self.git.repo.resolve()), ())
        target.unlink()
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value={}),
            mock.patch.dict(os.environ, {"GRABOWSKI_WORK_LANE_ROOT": str(lane_root)}),
        ):
            self.assertEqual(sandbox._native_advice_sandbox_binding(self.git.repo.resolve()), ())
        self.assertFalse(target.exists())

    def test_shared_advice_same_read_only_directory_for_both_roles(self) -> None:
        lane_id = "e" * 32
        lanes = self.root / "shared-lanes"
        worktree = self.git.repo.resolve()
        live = self._write_adler_lane_receipt(lanes, lane_id, worktree)
        state = self.root / "shared-adler"
        state.mkdir(mode=0o700)
        root = state / "worktree-inboxes"
        root.mkdir(mode=0o700)
        directory = root / f"{lane_id}.advice"
        directory.mkdir(mode=0o700)
        target = directory / "adler.json"
        pointer = worktree / ".adler" / "inbox.json"
        pointer.parent.mkdir(mode=0o700)
        pointer.symlink_to(target)
        writable = worktree / "write-scope.txt"
        writable.write_text("scope")
        note = directory / "controller.md"
        note.write_text("context")
        note.chmod(0o600)
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(os.environ, {"GRABOWSKI_WORK_LANE_ROOT": str(lanes),
                                         "GROSSER_ADLER_STATE_ROOT": str(state)}),
        ):
            binding = ((directory, Path("/tmp/grabowski-advice")), (directory, directory))
            self.assertEqual(sandbox._native_advice_sandbox_binding(worktree), binding)
            self.assertEqual(sandbox._native_advice_sandbox_binding(worktree, writer=False), binding)
            for writer in (True, False):
                argv = sandbox.minimal_sandbox_argv(workspace=worktree, command=["/usr/bin/true"],
                    workspace_writable=writer, writable_paths=[writable] if writer else [])
                reads = [(argv[i+1], argv[i+2]) for i,v in enumerate(argv) if v == "--ro-bind"]
                writes = [(argv[i+1], argv[i+2]) for i,v in enumerate(argv) if v == "--bind"]
                self.assertIn((str(directory), "/tmp/grabowski-advice"), reads)
                self.assertIn((str(directory), str(directory)), reads)
                self.assertNotIn((str(directory), str(directory)), writes)
            # Atomic publication changes the file, never the mounted directory.
            inode = directory.stat().st_ino
            for value in ("first", "second"):
                record = {"worktree": str(worktree), "lane_id": lane_id,
                          "contract": "adler-worktree-inbox-v1", "checkpoint": "1"*40,
                          "writer_identity": "grosser-adler-observer-v1",
                          "findings": [{"target_lane_id": lane_id, "checkpoint": "1"*40,
                                        "finding_id": "ga-test", "summary": value}]}
                temp = directory / "next"
                temp.write_text(json.dumps(record))
                temp.chmod(0o600)
                temp.replace(target)
                self.assertEqual(sandbox._native_advice_sandbox_binding(worktree, writer=False), binding)
                self.assertEqual(sandbox._checkpoint_view(worktree, lane_id, directory)["findings"][0]["summary"], value)
                self.assertEqual(directory.stat().st_ino, inode)
            self.assertFalse((directory / "adler-checkpoint.json").exists())
            self.assertFalse((lanes / f"{lane_id}.advice").exists())
            self.assertEqual(note.read_text(), "context")
            directory.chmod(0o755)
            try:
                self.assertEqual(sandbox._native_advice_sandbox_binding(worktree), ())
                self.assertEqual(sandbox._native_advice_sandbox_binding(worktree, writer=False), ())
            finally:
                directory.chmod(0o700)
            for unsafe_target in (root / f"{'f' * 32}.advice" / "adler.json", directory / "controller.md"):
                pointer.unlink()
                pointer.symlink_to(unsafe_target)
                self.assertEqual(sandbox._native_advice_sandbox_binding(worktree), ())
                self.assertEqual(sandbox._native_advice_sandbox_binding(worktree, writer=False), ())
                self.assertFalse((lanes / f"{lane_id}.advice").exists())
            pointer.unlink()
            pointer.symlink_to(target)
            pointer.parent.chmod(0o755)
            try:
                self.assertEqual(sandbox._native_advice_sandbox_binding(worktree), ())
                self.assertFalse((lanes / f"{lane_id}.advice").exists())
            finally:
                pointer.parent.chmod(0o700)

    def test_native_advice_is_bound_only_for_scoped_writer(self) -> None:
        lane_id = "d" * 32
        lane_root = self.root / "native-advice-writer-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, self.git.repo)
        writable = self.git.repo / "advice-test-writable.txt"
        writable.write_text("scope", encoding="utf-8")
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(os.environ, {"GRABOWSKI_WORK_LANE_ROOT": str(lane_root)}),
        ):
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo, command=["/usr/bin/true"],
                workspace_writable=True, writable_paths=[writable],
            )
            readonly = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo, command=["/usr/bin/true"],
                workspace_writable=False,
            )
        bindings = [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv) if item == "--ro-bind"
        ]
        self.assertIn((str((lane_root / f"{lane_id}.advice").resolve()), "/tmp/grabowski-advice"), bindings)
        self.assertNotIn("/tmp/grabowski-advice", readonly)


    def test_adler_inbox_target_is_bound_read_only_into_agent_sandbox(self) -> None:
        lane_id = "a" * 32
        state_root = self.root / "adler-state"
        inbox_root = state_root / "worktree-inboxes"
        inbox_root.mkdir(parents=True, mode=0o700)
        target = inbox_root / f"{lane_id}.json"
        target.write_text('{"findings": []}\n', encoding="utf-8")
        target.chmod(0o600)
        sidecar = self.git.repo / ".adler"
        sidecar.mkdir(mode=0o700)
        (sidecar / "inbox.json").symlink_to(target)
        lane_root = self.root / "adler-test-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, self.git.repo)
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(
                os.environ,
                {
                    "GROSSER_ADLER_STATE_ROOT": str(state_root),
                    "GRABOWSKI_WORK_LANE_ROOT": str(lane_root),
                },
            ),
        ):
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo,
                command=["/usr/bin/true"],
                workspace_writable=False,
            )
        bindings = [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv)
            if item == "--ro-bind"
        ]
        self.assertIn((str(target.resolve()), str(target)), bindings)
        self.assertNotIn("--bind", argv)

    def test_adler_inbox_target_accepts_symlinked_state_root(self) -> None:
        lane_id = "e" * 32
        real_state_root = self.root / "adler-state-real"
        inbox_root = real_state_root / "worktree-inboxes"
        inbox_root.mkdir(parents=True, mode=0o700)
        configured_state_root = self.root / "adler-state-link"
        configured_state_root.symlink_to(real_state_root, target_is_directory=True)
        target = inbox_root / f"{lane_id}.json"
        target.write_text('{"findings": []}\n', encoding="utf-8")
        target.chmod(0o600)
        sidecar = self.git.repo / ".adler"
        sidecar.mkdir(mode=0o700)
        (sidecar / "inbox.json").symlink_to(target)
        lane_root = self.root / "adler-symlink-root-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, self.git.repo)
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(
                os.environ,
                {
                    "GROSSER_ADLER_STATE_ROOT": str(configured_state_root),
                    "GRABOWSKI_WORK_LANE_ROOT": str(lane_root),
                },
            ),
        ):
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo,
                command=["/usr/bin/true"],
                workspace_writable=False,
            )
        bindings = [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv)
            if item == "--ro-bind"
        ]
        self.assertIn((str(target.resolve()), str(target)), bindings)

    def test_symlink_loop_adler_state_root_does_not_block_agent_sandbox(self) -> None:
        loop_a = self.root / "adler-state-loop-a"
        loop_b = self.root / "adler-state-loop-b"
        loop_a.symlink_to(loop_b, target_is_directory=True)
        loop_b.symlink_to(loop_a, target_is_directory=True)
        sidecar = self.git.repo / ".adler"
        sidecar.mkdir(mode=0o700)
        target = self.root / "unreachable-adler-inbox.json"
        (sidecar / "inbox.json").symlink_to(target)
        with mock.patch.dict(
            os.environ,
            {"GROSSER_ADLER_STATE_ROOT": str(loop_a)},
        ):
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo,
                command=["/usr/bin/true"],
                workspace_writable=False,
            )
        self.assertNotIn(str(target), argv)

    def test_missing_adler_inbox_target_does_not_block_agent_sandbox(self) -> None:
        lane_id = "b" * 32
        state_root = self.root / "adler-state-missing"
        target = state_root / "worktree-inboxes" / f"{lane_id}.json"
        sidecar = self.git.repo / ".adler"
        sidecar.mkdir(mode=0o700)
        (sidecar / "inbox.json").symlink_to(target)
        lane_root = self.root / "adler-missing-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, self.git.repo)
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(
                os.environ,
                {
                    "GROSSER_ADLER_STATE_ROOT": str(state_root),
                    "GRABOWSKI_WORK_LANE_ROOT": str(lane_root),
                },
            ),
        ):
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo,
                command=["/usr/bin/true"],
                workspace_writable=False,
            )
        self.assertNotIn(str(target), argv)

    def test_adler_inbox_pointer_cannot_cross_authenticated_lane_boundary(self) -> None:
        lane_id = "c" * 32
        state_root = self.root / "adler-state-cross-lane"
        inbox_root = state_root / "worktree-inboxes"
        inbox_root.mkdir(parents=True, mode=0o700)
        target = inbox_root / f"{lane_id}.json"
        target.write_text('{"findings": ["private"]}\n', encoding="utf-8")
        target.chmod(0o600)
        sidecar = self.git.repo / ".adler"
        sidecar.mkdir(mode=0o700)
        (sidecar / "inbox.json").symlink_to(target)
        other_worktree = self.root / "other-worktree"
        other_worktree.mkdir()
        lane_root = self.root / "cross-lane-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, other_worktree)
        with (
            mock.patch.object(sandbox, "_inspect_live_resources", return_value=live),
            mock.patch.dict(
                os.environ,
                {
                    "GROSSER_ADLER_STATE_ROOT": str(state_root),
                    "GRABOWSKI_WORK_LANE_ROOT": str(lane_root),
                },
            ),
        ):
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo,
                command=["/usr/bin/true"],
                workspace_writable=False,
            )
        self.assertNotIn(str(target), argv)

    def test_adler_inbox_binding_requires_live_lane_checkout_resources(self) -> None:
        lane_id = "d" * 32
        state_root = self.root / "adler-state-live-lease"
        inbox_root = state_root / "worktree-inboxes"
        inbox_root.mkdir(parents=True, mode=0o700)
        target = inbox_root / f"{lane_id}.json"
        target.write_text('{"findings": ["private"]}\n', encoding="utf-8")
        target.chmod(0o600)
        sidecar = self.git.repo / ".adler"
        sidecar.mkdir(mode=0o700)
        (sidecar / "inbox.json").symlink_to(target)
        lane_root = self.root / "live-lease-work-lanes"
        live = self._write_adler_lane_receipt(lane_root, lane_id, self.git.repo)
        path_key, branch_key = list(live)
        stale_cases = [
            {},
            {
                path_key: {"resource_key": path_key, "owner_id": "lane:" + "e" * 32},
                branch_key: live[branch_key],
            },
        ]
        for observed in stale_cases:
            with (
                self.subTest(observed=observed),
                mock.patch.object(sandbox, "_inspect_live_resources", return_value=observed),
                mock.patch.dict(
                    os.environ,
                    {
                        "GROSSER_ADLER_STATE_ROOT": str(state_root),
                        "GRABOWSKI_WORK_LANE_ROOT": str(lane_root),
                    },
                ),
            ):
                argv = sandbox.minimal_sandbox_argv(
                    workspace=self.git.repo,
                    command=["/usr/bin/true"],
                    workspace_writable=False,
                )
            self.assertNotIn(str(target), argv)

    def test_claude_profile_binds_binary_and_private_auth_without_home(self) -> None:
        auth_root = self.root / "claude-auth"
        auth_root.mkdir(mode=0o700)
        credentials = auth_root / ".credentials.json"
        credentials.write_text("{}\n", encoding="utf-8")
        credentials.chmod(0o600)
        executable = self.root / "claude-bin"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CLAUDE_BIN": str(executable),
                "GRABOWSKI_CLAUDE_AUTH_ROOT": str(auth_root),
                "GRABOWSKI_CLAUDE_ROOT_CONFIG": str(self.root / "missing-root-config"),
            },
            clear=False,
        ):
            prepared = sandbox.prepare_external_agent_command(["claude", "--version"])
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo,
                command=list(prepared.command),
                workspace_writable=False,
                extra_read_only=prepared.extra_read_only,
                extra_directories=prepared.extra_directories,
            )
        self.assertEqual(prepared.profile, sandbox.CLAUDE_PROFILE)
        self.assertEqual(prepared.command[0], str(sandbox.CLAUDE_SANDBOX_EXECUTABLE))
        self.assertIn(str(executable.resolve()), argv)
        self.assertIn(str(sandbox.CLAUDE_SANDBOX_EXECUTABLE), argv)
        self.assertIn(str(credentials.resolve()), argv)
        self.assertIn(str(sandbox.CLAUDE_SANDBOX_CONFIG_DIR / ".credentials.json"), argv)
        self.assertNotIn(str(Path.home()), argv)

    def test_codex_profile_binds_binary_and_dedicated_auth_without_home(self) -> None:
        auth_root = self.root / "codex-dedicated-auth"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("{}\n", encoding="utf-8")
        auth.chmod(0o600)
        executable = self.root / "codex-bin"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        code_mode_host = self.root / "codex-code-mode-host"
        code_mode_host.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        code_mode_host.chmod(0o755)
        command = [
            "codex",
            "exec",
            "-m",
            "gpt-6-astra",
            "-c",
            'model_reasoning_effort="ultra"',
        ]
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            prepared = sandbox.prepare_external_agent_command(command)
            argv = sandbox.minimal_sandbox_argv(
                workspace=self.git.repo,
                command=list(prepared.command),
                workspace_writable=False,
                extra_read_only=prepared.extra_read_only,
                extra_read_write=prepared.extra_read_write,
                extra_directories=prepared.extra_directories,
            )
        self.assertEqual(prepared.profile, sandbox.CODEX_PROFILE)
        self.assertEqual(
            prepared.probe_executable, str(sandbox.CODEX_SANDBOX_EXECUTABLE)
        )
        self.assertEqual(
            prepared.command[:4], (str(sandbox.sandbox_python_executable()), "-I", "-S", "-c")
        )
        self.assertEqual(prepared.command[4], sandbox._CODEX_AUTH_SERIALIZED_LAUNCH_SOURCE)
        self.assertIn(str(sandbox.CODEX_SANDBOX_EXECUTABLE), prepared.command)
        expected_codex_args = [
            "-c",
            "sandbox_workspace_write.exclude_slash_tmp=true",
            "-c",
            "sandbox_workspace_write.exclude_tmpdir_env_var=true",
            *command[1:],
        ]
        self.assertEqual(
            list(prepared.command[-len(expected_codex_args) :]), expected_codex_args
        )
        self.assertIn(str(executable.resolve()), argv)
        self.assertIn(str(sandbox.CODEX_SANDBOX_EXECUTABLE), argv)
        self.assertIn(str(code_mode_host.resolve()), argv)
        self.assertIn(str(sandbox.CODEX_SANDBOX_CODE_MODE_HOST), argv)
        writable_bindings = [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv)
            if item == "--bind"
        ]
        self.assertIn(
            (
                str(auth.resolve()),
                str(sandbox.CODEX_SANDBOX_CONFIG_DIR / "auth.json"),
            ),
            writable_bindings,
        )
        self.assertEqual(writable_bindings, [
            (str(auth.resolve()), str(sandbox.CODEX_SANDBOX_CONFIG_DIR / "auth.json")),
        ])
        self.assertEqual(auth.read_text(), "{}\n")
        self.assertEqual(stat.S_IMODE(auth.stat().st_mode), 0o600)
        self.assertFalse((auth_root / ".auth.lock").exists())
        self.assertEqual(stat.S_IMODE(auth_root.stat().st_mode), 0o700)
        self.assertNotIn(str(Path.home() / ".codex"), argv)

    def test_codex_profile_protects_durable_auth_from_inner_workspace_write(
        self,
    ) -> None:
        auth_root = self.root / "codex-dedicated-auth-protected-tmp"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("{}\n", encoding="utf-8")
        auth.chmod(0o600)
        executable = self.root / "codex-bin-protected-tmp"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            prepared = sandbox.prepare_external_agent_command(
                ["codex", "exec", "--sandbox", "workspace-write", "prompt"]
            )
        codex_index = prepared.command.index(str(sandbox.CODEX_SANDBOX_EXECUTABLE))
        self.assertEqual(
            prepared.command[codex_index + 1 : codex_index + 5],
            (
                "-c",
                "sandbox_workspace_write.exclude_slash_tmp=true",
                "-c",
                "sandbox_workspace_write.exclude_tmpdir_env_var=true",
            ),
        )
        self.assertIn("--sandbox", prepared.command)
        self.assertIn("workspace-write", prepared.command)

    def test_codex_profile_rejects_tmp_write_policy_override(self) -> None:
        auth_root = self.root / "codex-dedicated-auth-policy-override"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("{}\n", encoding="utf-8")
        auth.chmod(0o600)
        executable = self.root / "codex-bin-policy-override"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            with self.assertRaisesRegex(
                sandbox.AgentSandboxError, "controlled by Grabowski"
            ):
                sandbox.prepare_external_agent_command(
                    [
                        "codex",
                        "-c",
                        "sandbox_workspace_write.exclude_slash_tmp=false",
                        "exec",
                        "--sandbox",
                        "workspace-write",
                        "prompt",
                    ]
                )

    def test_codex_profile_preserves_refreshed_dedicated_auth_across_sandboxes(
        self,
    ) -> None:
        try:
            sandbox.require_bwrap()
        except sandbox.AgentSandboxError as exc:
            self.skipTest(str(exc))
        auth_root = self.root / "codex-dedicated-auth-persistent"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("dedicated-original\n", encoding="utf-8")
        auth.chmod(0o600)
        executable = self.root / "codex-persistent-bin"
        executable.write_text(
            f"#!{sandbox.sandbox_python_executable()}\n"
            "from pathlib import Path\n"
            "auth = Path.home() / '.codex' / 'auth.json'\n"
            "config = Path.home() / '.codex' / 'config.toml'\n"
            "current = auth.read_text(encoding='utf-8').strip()\n"
            "print(current)\n"
            "print(oct(auth.stat().st_mode & 0o777))\n"
            "print(f'config_exists={config.exists()}')\n"
            "if current == 'dedicated-original':\n"
            "    auth.write_text('sandbox-refreshed\\n', encoding='utf-8')\n"
            "    config.write_text('writer-planted = true\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)

        def run_once() -> subprocess.CompletedProcess[str]:
            prepared = sandbox.prepare_external_agent_command(["codex"])
            argv = sandbox.runtime_sandbox_argv(
                sandbox.minimal_sandbox_argv(
                    workspace=self.git.repo,
                    command=list(prepared.command),
                    workspace_writable=False,
                    extra_read_only=prepared.extra_read_only,
                    extra_read_write=prepared.extra_read_write,
                    extra_directories=prepared.extra_directories,
                )
            )
            return subprocess.run(
                argv,
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )

        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            first = run_once()
            second = run_once()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("dedicated-original", first.stdout)
        self.assertIn("sandbox-refreshed", second.stdout)
        self.assertIn("0o600", first.stdout)
        self.assertIn("0o600", second.stdout)
        self.assertIn("config_exists=False", first.stdout)
        self.assertIn("config_exists=False", second.stdout)
        self.assertEqual(auth.read_text(), "sandbox-refreshed\n")
        self.assertFalse((auth_root / "config.toml").exists())

    def test_codex_profile_serializes_concurrent_refreshes(self) -> None:
        try:
            sandbox.require_bwrap()
        except sandbox.AgentSandboxError as exc:
            self.skipTest(str(exc))
        auth_root = self.root / "codex-dedicated-auth-concurrent"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("start\n", encoding="utf-8")
        auth.chmod(0o600)
        executable = self.root / "codex-concurrent-bin"
        executable.write_text(
            f"#!{sandbox.sandbox_python_executable()}\n"
            "from pathlib import Path\n"
            "import time\n"
            "auth = Path.home() / '.codex' / 'auth.json'\n"
            "current = auth.read_text(encoding='utf-8').strip()\n"
            "print(current, flush=True)\n"
            "if current == 'start':\n"
            "    time.sleep(0.5)\n"
            "    auth.write_text('rotated\\n', encoding='utf-8')\n"
            "elif current == 'rotated':\n"
            "    auth.write_text('rotated-again\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)

        def argv_once() -> list[str]:
            prepared = sandbox.prepare_external_agent_command(["codex"])
            return sandbox.runtime_sandbox_argv(
                sandbox.minimal_sandbox_argv(
                    workspace=self.git.repo,
                    command=list(prepared.command),
                    workspace_writable=False,
                    extra_read_only=prepared.extra_read_only,
                    extra_read_write=prepared.extra_read_write,
                    extra_directories=prepared.extra_directories,
                )
            )

        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            first_argv = argv_once()
            second_argv = argv_once()
            first = subprocess.Popen(
                first_argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            second = subprocess.Popen(
                second_argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            first_stdout, first_stderr = first.communicate(timeout=10)
            second_stdout, second_stderr = second.communicate(timeout=10)
        self.assertEqual(first.returncode, 0, first_stderr)
        self.assertEqual(second.returncode, 0, second_stderr)
        self.assertEqual({first_stdout.strip(), second_stdout.strip()}, {"start", "rotated"})
        self.assertEqual(auth.read_text(), "rotated-again\n")

    def test_codex_toolchain_probe_targets_codex_not_lock_wrapper(self) -> None:
        auth_root = self.root / "codex-dedicated-auth-probe"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("{}\n", encoding="utf-8")
        auth.chmod(0o600)
        executable = self.root / "codex-probe-bin"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        calls: list[list[str]] = []

        def probe(
            repo: Path, command: list[str], declared_command: list[str]
        ) -> tuple[dict[str, object], None, int]:
            del repo, declared_command
            calls.append(command)
            return (
                {
                    "executable_found": True,
                    "resolved_executable": str(sandbox.CODEX_SANDBOX_EXECUTABLE),
                },
                None,
                0,
            )

        with (
            mock.patch.dict(
                os.environ,
                {
                    "GRABOWSKI_CODEX_BIN": str(executable),
                    "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
                },
                clear=False,
            ),
            mock.patch.object(
                role, "_probe_json_for_declared_command", side_effect=probe
            ),
        ):
            result = role.toolchain_probe(self.git.repo, ["codex", "--version"])
        self.assertTrue(result["passed"])
        self.assertEqual(result["executable"], str(sandbox.CODEX_SANDBOX_EXECUTABLE))
        self.assertEqual(calls[0][-1], str(sandbox.CODEX_SANDBOX_EXECUTABLE))
        self.assertNotEqual(calls[0][-1], "/usr/bin/python3")

    def test_codex_profile_requires_dedicated_auth_root(self) -> None:
        missing_root = self.root / "missing-codex-dedicated-auth"
        executable = self.root / "codex-bin-missing-auth"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(missing_root),
            },
            clear=False,
        ):
            with self.assertRaisesRegex(
                sandbox.AgentSandboxError, "provision an independent login"
            ):
                sandbox.prepare_external_agent_command(["codex", "--version"])

    def test_codex_profile_rejects_normal_host_auth_root(self) -> None:
        executable = self.root / "codex-bin-host-auth"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(Path.home() / ".codex"),
            },
            clear=False,
        ):
            with self.assertRaisesRegex(
                sandbox.AgentSandboxError, "must be separate from the normal host"
            ):
                sandbox.prepare_external_agent_command(["codex", "--version"])

    def test_codex_profile_rejects_copied_host_credential(self) -> None:
        fake_home = self.root / "fake-home"
        host_root = fake_home / ".codex"
        host_root.mkdir(parents=True, mode=0o700)
        host_auth = host_root / "auth.json"
        host_auth.write_text("same-rotating-credential\n", encoding="utf-8")
        host_auth.chmod(0o600)
        auth_root = self.root / "codex-dedicated-auth-copy"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_bytes(host_auth.read_bytes())
        auth.chmod(0o600)
        executable = self.root / "codex-bin-copied-auth"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with (
            mock.patch.object(sandbox.Path, "home", return_value=fake_home),
            mock.patch.dict(
                os.environ,
                {
                    "GRABOWSKI_CODEX_BIN": str(executable),
                    "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
                },
                clear=False,
            ),
        ):
            with self.assertRaisesRegex(
                sandbox.AgentSandboxError, "provision an independent login instead of copying"
            ):
                sandbox.prepare_external_agent_command(["codex", "--version"])

    def test_codex_profile_rejects_host_symlink_to_dedicated_credential(self) -> None:
        fake_home = self.root / "fake-home-symlink"
        host_root = fake_home / ".codex"
        host_root.mkdir(parents=True, mode=0o700)
        auth_root = self.root / "codex-dedicated-auth-link"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("dedicated-rotating-credential\n", encoding="utf-8")
        auth.chmod(0o600)
        (host_root / "auth.json").symlink_to(auth)
        executable = self.root / "codex-bin-linked-auth"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with (
            mock.patch.object(sandbox.Path, "home", return_value=fake_home),
            mock.patch.dict(
                os.environ,
                {
                    "GRABOWSKI_CODEX_BIN": str(executable),
                    "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
                },
                clear=False,
            ),
        ):
            with self.assertRaisesRegex(
                sandbox.AgentSandboxError, "instead of copying or linking"
            ):
                sandbox.prepare_external_agent_command(["codex", "--version"])

    def test_codex_profile_rejects_non_private_auth(self) -> None:
        auth_root = self.root / "codex-dedicated-auth-public"
        auth_root.mkdir(mode=0o700)
        auth = auth_root / "auth.json"
        auth.write_text("{}\n", encoding="utf-8")
        auth.chmod(0o644)
        executable = self.root / "codex-bin-public"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CODEX_BIN": str(executable),
                "GRABOWSKI_CODEX_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            with self.assertRaisesRegex(sandbox.AgentSandboxError, "owner-private"):
                sandbox.prepare_external_agent_command(["codex", "--version"])

    def test_claude_profile_rejects_non_private_credentials(self) -> None:
        auth_root = self.root / "claude-auth-public"
        auth_root.mkdir()
        credentials = auth_root / ".credentials.json"
        credentials.write_text("{}\n", encoding="utf-8")
        credentials.chmod(0o644)
        executable = self.root / "claude-bin-public"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CLAUDE_BIN": str(executable),
                "GRABOWSKI_CLAUDE_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            with self.assertRaisesRegex(sandbox.AgentSandboxError, "owner-private"):
                sandbox.prepare_external_agent_command(["claude", "--version"])

    def test_claude_profile_still_rejects_symlinked_credentials(self) -> None:
        auth_root = self.root / "claude-auth-symlink"
        auth_root.mkdir(mode=0o700)
        private_credentials = self.root / "private-credentials.json"
        private_credentials.write_text("{}\n", encoding="utf-8")
        private_credentials.chmod(0o600)
        (auth_root / ".credentials.json").symlink_to(private_credentials)
        executable = self.root / "claude-bin-symlink-auth"
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        with mock.patch.dict(
            os.environ,
            {
                "GRABOWSKI_CLAUDE_BIN": str(executable),
                "GRABOWSKI_CLAUDE_AUTH_ROOT": str(auth_root),
            },
            clear=False,
        ):
            with self.assertRaisesRegex(
                sandbox.AgentSandboxError, "absolute non-symlink path"
            ):
                sandbox.prepare_external_agent_command(["claude", "--version"])

    def test_partial_creation_blocks_status_success_collect_and_close(self) -> None:
        manifest = self.manifest()
        manifest["creation_state"] = "creating"
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace, "_git_snapshot", return_value={"dirty": False}),
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ):
            status = workspace.grabowski_agent_workspace_status(manifest["workspace_id"])
        self.assertFalse(status["creation_ready"])
        self.assertFalse(status["closeable"])
        self.assertFalse(status["success_ready"])

        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            collected = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(collected["state"], "creation_incomplete")
        self.assertIn("creation_state_not_ready", collected["completion_errors"])

        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(workspace.AgentWorkspaceError, "creation is incomplete"):
                workspace.grabowski_agent_workspace_close(
                    manifest["workspace_id"],
                    self.git.base,
                    "0" * 64,
                    "1" * 64,
                )

    def test_create_admission_blocks_before_lifecycle_or_git_mutation(self) -> None:
        binding_id = "thread-admission-block"
        target = self.root / "admission-block-writer"
        assessment = {
            "schema_version": 1,
            "kind": "grabowski.repository_work_admission",
            "decision": "blocked",
            "assessment_sha256": "a" * 64,
            "blocker_codes": ["dirty-worktree"],
            "blockers": [
                {
                    "code": "dirty-worktree",
                    "path": str(self.root / "foreign-dirty"),
                }
            ],
            "read_only": True,
        }
        release = mock.Mock(return_value={"released": []})
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace, "_verify_bureau_binding", side_effect=binding_evidence
            ),
            mock.patch.object(
                workspace.resources,
                "acquire_resources",
                return_value={"leases": []},
            ),
            mock.patch.object(
                workspace.resources, "release_resources", release
            ),
            mock.patch.object(
                workspace.work_admission,
                "require_repository_admission",
                side_effect=workspace.work_admission.WorkAdmissionBlocked(
                    assessment
                ),
            ) as admission,
            mock.patch.object(
                workspace, "_reserve_writer_checkout_lifecycle"
            ) as reserve,
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError,
                "repository work admission blocked: dirty-worktree",
            ):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus",
                    binding_id=binding_id,
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/admission-block",
                    writer_worktree=str(target),
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )

        admission.assert_called_once()
        reserve.assert_not_called()
        start.assert_not_called()
        release.assert_called_once()
        self.assertFalse(target.exists())
        workspace_id, _session = workspace._workspace_identity(
            "thread_focus", binding_id, self.git.repo, self.git.base
        )
        manifest = workspace._manifest(workspace_id)
        self.assertEqual(manifest["work_admission"], assessment)
        failure = json.loads(
            (self.state / workspace_id / "create-failure.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertFalse(failure["worktree_create_attempted"])
        self.assertTrue(failure["lease_released"])
        self.assertEqual(
            failure["work_admission"],
            {
                "decision": "blocked",
                "assessment_sha256": "a" * 64,
                "blocker_codes": ["dirty-worktree"],
            },
        )

    def test_create_blocks_writer_when_exact_sandbox_preflight_fails(self) -> None:
        state = {"held": False}
        observed = {"add": False}
        original_run = workspace._run

        @contextmanager
        def operation_lock():
            self.assertFalse(state["held"])
            state["held"] = True
            try:
                yield
            finally:
                state["held"] = False

        def observed_run(cwd: Path, argv: list[str], *, timeout: int = 120):
            if argv[:3] == ["git", "worktree", "add"]:
                observed["add"] = True
                self.assertTrue(state["held"])
            return original_run(cwd, argv, timeout=timeout)

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
            mock.patch.object(workspace.resources, "acquire_resources", return_value={"leases": []}),
            mock.patch.object(workspace.resources, "release_resources", return_value={"released": []}),
            mock.patch.object(
                workspace.checkouts,
                "_operation_lock",
                operation_lock,
            ),
            mock.patch.object(
                workspace,
                "_run",
                side_effect=observed_run,
            ),
            mock.patch.object(
                workspace,
                "_role_toolchain_preflight",
                return_value={
                    "role": "writer",
                    "command_sha256": "a" * 64,
                    "passed": False,
                    "failure_classification": "environment_toolchain_failure",
                    "external_agent_profile": sandbox.CLAUDE_PROFILE,
                },
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError, "writer toolchain preflight failed"
            ):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus",
                    binding_id="thread-writer-preflight",
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/writer-preflight",
                    writer_worktree=str(self.root / "writer-preflight"),
                    allowed_paths=["src"],
                    writer_argv=["claude", "--version"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )
        start.assert_not_called()
        self.assertTrue(observed["add"])
        self.assertFalse(state["held"])

    def test_controller_pending_review_has_deferred_not_fake_passed_toolchain_preflight(self) -> None:
        # The controller-review sentinel is never run. An executable probe for
        # its python3 -c placeholder is an artificial NixOS bootstrap blocker.
        command = list(workspace.CONTROLLER_SELF_REVIEW_PENDING_ARGV)
        manifest = {"commands": {"review": command}}
        with mock.patch.object(
            workspace, "_role_toolchain_preflight",
            side_effect=AssertionError("non-executed controller sentinel was probed"),
        ) as probe:
            result = workspace._creation_role_preflight(manifest, "review", command)
        probe.assert_not_called()
        self.assertEqual(result["command_sha256"], workspace._sha256_json(command))
        self.assertEqual(result["failure_classification"], "controller_self_review_pending")
        self.assertIs(result["passed"], False)
        self.assertIs(result["deferred"], True)
        self.assertIs(result["executed"], False)

        with mock.patch.object(
            workspace, "_role_toolchain_preflight",
            return_value={"passed": False, "failure_classification": "environment_toolchain_failure"},
        ) as probe:
            ordinary = workspace._creation_role_preflight(manifest, "review", ["true"])
        probe.assert_called_once_with(manifest, "review", ["true"])
        self.assertIs(ordinary["passed"], False)

    def test_create_blocks_before_writer_when_read_only_role_preflight_fails(self) -> None:
        calls: list[str] = []

        def preflight(_manifest, role_name, _command):
            calls.append(role_name)
            result = passing_toolchain_preflight(_manifest, role_name, _command)
            if role_name == "tests":
                result.update({
                    "passed": False,
                    "failure_classification": "environment_toolchain_failure",
                })
            return result

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
            mock.patch.object(workspace.resources, "acquire_resources", return_value={"leases": []}),
            mock.patch.object(workspace.resources, "release_resources", return_value={"released": []}),
            mock.patch.object(workspace, "_role_toolchain_preflight", side_effect=preflight),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError, "tests toolchain preflight failed"
            ):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus",
                    binding_id="thread-tests-preflight",
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/tests-preflight",
                    writer_worktree=str(self.root / "tests-preflight"),
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["/usr/bin/python3", "-m", "missing_test_tool"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )
        self.assertEqual(calls, ["writer", "tests"])
        start.assert_not_called()
        self.assertFalse((self.root / "tests-preflight").exists())

    def test_workspace_shadow_capture_is_confined_to_test_state(self) -> None:
        self.assertEqual(
            os.environ.get("GRABOWSKI_ROUTING_SHADOW_COHORT_ROOT"),
            str(self.shadow_cohort_root),
        )
        self.assertFalse(self.shadow_cohort_root.exists())

        manifest = {
            "workspace_id": "gaw-test-shadow-isolation-12345678",
            "plan_sha256": "a" * 64,
            "tasks": {"writer": None, "tests": None, "review": None},
            "route_evidence": complete_route_evidence(),
        }
        result = workspace._capture_routing_shadow_prospective_best_effort(manifest)

        self.assertEqual(result["status"], "created")
        self.assertTrue((self.shadow_cohort_root / "prospective").is_dir())
        self.assertTrue((self.shadow_cohort_root / "attempts").is_dir())

    def test_create_rollback_preserves_dirty_writer_worktree(self) -> None:
        plan_id, _ = workspace._workspace_identity("thread_focus", "thread-rollback", self.git.repo, self.git.base)
        def fake_task_start(**kwargs):
            worktree = Path(kwargs["cwd"])
            (worktree / "src" / "unsaved.py").write_text("unsaved = True\n", encoding="utf-8")
            return {
                "task": {
                    "task_id": "writer-task",
                    "host": kwargs["host"],
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
            mock.patch.object(workspace.resources, "acquire_resources", return_value={"leases": []}),
            mock.patch.object(workspace.resources, "release_resources", return_value={"released": []}),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=fake_task_start),
            mock.patch.object(workspace.tasks, "grabowski_task_cancel"),
            mock.patch.object(workspace, "_create_tmux", side_effect=RuntimeError("tmux failed")),
        ):
            with self.assertRaisesRegex(RuntimeError, "tmux failed"):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus", binding_id="thread-rollback", repository=str(self.git.repo),
                    expected_base_head=self.git.base, writer_branch="feat/rollback",
                    writer_worktree=str(self.root / "rollback-writer"), allowed_paths=["src"],
                    writer_argv=["true"], test_argv=["true"], review_argv=["true"], runtime_seconds=600,
                )
        self.assertTrue((self.root / "rollback-writer" / "src" / "unsaved.py").is_file())
        failure = json.loads((self.state / plan_id / "create-failure.json").read_text())
        self.assertTrue(failure["worktree_preserved"])


    def test_create_audit_failure_never_publishes_ready_workspace(self) -> None:
        binding_id = "thread-audit-failure"
        plan_id, _ = workspace._workspace_identity(
            "thread_focus", binding_id, self.git.repo, self.git.base
        )
        cancel = mock.Mock(
            return_value={"task": {"state": "cancelled"}, "result": {"returncode": 0}}
        )
        release = mock.Mock(return_value={"released": []})

        def fake_task_start(**kwargs):
            return {
                "task": {
                    "task_id": "writer-task",
                    "host": kwargs["host"],
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
            mock.patch.object(workspace.resources, "acquire_resources", return_value={"leases": [{}]}),
            mock.patch.object(workspace.resources, "release_resources", release),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=fake_task_start),
            mock.patch.object(workspace.tasks, "grabowski_task_cancel", cancel),
            mock.patch.object(
                workspace,
                "_create_tmux",
                return_value={"captain": "%1", "writer": "%2", "tests": "%3", "review": "%4"},
            ),
            mock.patch.object(
                workspace,
                "_tmux_result",
                return_value={"returncode": 0, "stdout": "", "stderr": ""},
            ),
            mock.patch.object(workspace.base, "_append_audit", side_effect=RuntimeError("audit unavailable")),
        ):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus",
                    binding_id=binding_id,
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/audit-failure",
                    writer_worktree=str(self.root / "audit-failure-writer"),
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )
        manifest = workspace._manifest(plan_id)
        self.assertEqual(manifest["creation_state"], "creating")
        failure = json.loads(
            (self.state / plan_id / "create-failure.json").read_text(encoding="utf-8")
        )
        self.assertIn("audit unavailable", failure["error"])
        self.assertTrue(failure["writer_cancel_confirmed"])
        self.assertTrue(failure["lease_released"])
        cancel.assert_called_once_with("writer-task")
        release.assert_called_once()

    def test_create_retry_returns_only_complete_live_workspace_as_idempotent(self) -> None:
        binding_id = "thread-idempotent"
        worktree = self.root / "idempotent-writer"
        create_kwargs = {
            "route_evidence": complete_route_evidence(),
            "binding_kind": "thread_focus",
            "binding_id": binding_id,
            "repository": str(self.git.repo),
            "expected_base_head": self.git.base,
            "writer_branch": "feat/idempotent",
            "writer_worktree": str(worktree),
            "allowed_paths": ["src"],
            "writer_argv": ["true"],
            "test_argv": ["true"],
            "review_argv": ["true"],
            "forbidden_paths": [],
            "runtime_seconds": 600,
            "memory_max_bytes": None,
        }
        plan = workspace._normalize_create(
            **create_kwargs,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        directory = self.state / plan["workspace_id"]
        directory.mkdir(parents=True, mode=0o700)
        manifest = {
            **plan,
            "plan_sha256": workspace._sha256_json(plan),
            "creation_state": "ready",
            "created_at": workspace._utc(),
            "updated_at": workspace._utc(),
            "tasks": {"writer": "writer-task", "tests": None, "review": None},
            "task_start_intents": {},
            "pane_ids": {"captain": "%1", "writer": "%2", "tests": "%3", "review": "%4"},
            "collection": None,
            "close_receipt": None,
        }
        workspace._atomic_json(directory / "manifest.json", manifest)
        leases = [{"resource_key": key} for key in plan["resources"]["lease_keys"]]
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_pane_ids", return_value={"%1", "%2", "%3", "%4"}),
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={
                    "task_id": "writer-task",
                    "state": "running",
                    "terminal": False,
                    "host": workspace.AGENT_WORKSPACE_TASK_HOST,
                    "argv_sha256": workspace._sha256_json(workspace._writer_task_argv(manifest)),
                    "cwd": str(worktree),
                },
            ),
            mock.patch.object(
                workspace,
                "_writer_create_identity",
                return_value={
                    "writer_branch_matches": True,
                    "writer_head": self.git.base,
                    "writer_branch": "feat/idempotent",
                    "writer_worktree": str(worktree),
                },
            ),
            mock.patch.object(workspace, "_validate_new_workspace_collisions") as collision_check,
        ):
            result = workspace.grabowski_agent_workspace_create(**create_kwargs)
        self.assertTrue(result["idempotent"])
        self.assertTrue(result["tmux_live"])
        collision_check.assert_not_called()

    def test_create_retry_blocks_live_pane_task_and_git_drift(self) -> None:
        plan = workspace._normalize_create(
            binding_kind="thread_focus",
            binding_id="thread-live-drift",
            repository=str(self.git.repo),
            expected_base_head=self.git.base,
            writer_branch="feat/live-drift",
            writer_worktree=str(self.root / "live-drift-writer"),
            allowed_paths=["src"],
            forbidden_paths=[],
            writer_argv=["true"],
            test_argv=["true"],
            review_argv=["true"],
            runtime_seconds=600,
            memory_max_bytes=None,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        directory = self.state / plan["workspace_id"]
        directory.mkdir(parents=True, mode=0o700)
        manifest = {
            **plan,
            "plan_sha256": workspace._sha256_json(plan),
            "creation_state": "ready",
            "created_at": workspace._utc(),
            "updated_at": workspace._utc(),
            "tasks": {"writer": "writer-task", "tests": None, "review": None},
            "task_start_intents": {},
            "pane_ids": {"captain": "%1", "writer": "%2", "tests": "%3", "review": "%4"},
            "collection": None,
            "close_receipt": None,
        }
        workspace._atomic_json(directory / "manifest.json", manifest)
        leases = [{"resource_key": key} for key in plan["resources"]["lease_keys"]]
        valid_task = {
            "task_id": "writer-task",
            "host": workspace.AGENT_WORKSPACE_TASK_HOST,
            "state": "running",
            "terminal": False,
            "argv_sha256": workspace._sha256_json(workspace._writer_task_argv(manifest)),
            "cwd": plan["writer_worktree"],
        }
        valid_identity = {
            "writer_branch_matches": True,
            "writer_head": self.git.base,
            "writer_branch": plan["writer_branch"],
            "writer_worktree": plan["writer_worktree"],
        }
        cases = (
            (
                "tmux_pane_inventory_mismatch",
                {"%1", "%2", "%3", "%99"},
                valid_task,
                valid_identity,
            ),
            (
                "writer_task_argv_mismatch",
                {"%1", "%2", "%3", "%4"},
                {**valid_task, "argv_sha256": "0" * 64},
                valid_identity,
            ),
            (
                "writer_task_cwd_mismatch",
                {"%1", "%2", "%3", "%4"},
                {**valid_task, "cwd": str(self.root / "other")},
                valid_identity,
            ),
            (
                "writer_branch_mismatch",
                {"%1", "%2", "%3", "%4"},
                valid_task,
                {**valid_identity, "writer_branch_matches": False},
            ),
            (
                "writer_head_mismatch",
                {"%1", "%2", "%3", "%4"},
                valid_task,
                {**valid_identity, "writer_head": "f" * 40},
            ),
        )
        for expected_error, pane_ids, task_state, identity in cases:
            with self.subTest(expected_error=expected_error):
                with (
                    mock.patch.object(workspace.resources, "list_resources", return_value=leases),
                    mock.patch.object(workspace, "_tmux_has_session", return_value=True),
                    mock.patch.object(workspace, "_tmux_pane_ids", return_value=pane_ids),
                    mock.patch.object(workspace, "_task_public", return_value=task_state),
                    mock.patch.object(workspace, "_writer_create_identity", return_value=identity),
                ):
                    result = workspace._existing_workspace_response(
                        directory=directory,
                        plan=plan,
                        plan_sha256=workspace._sha256_json(plan),
                    )
                self.assertFalse(result["idempotent"])
                self.assertEqual(result["state"], "creation_runtime_incomplete")
                self.assertIn(expected_error, result["runtime_errors"])

    def test_create_retry_blocks_failed_or_incomplete_manifest(self) -> None:
        for state_kind in ("failed", "incomplete"):
            with self.subTest(state_kind=state_kind):
                binding_id = f"thread-{state_kind}"
                create_kwargs = {
                    "route_evidence": complete_route_evidence(),
                    "binding_kind": "thread_focus",
                    "binding_id": binding_id,
                    "repository": str(self.git.repo),
                    "expected_base_head": self.git.base,
                    "writer_branch": f"feat/{state_kind}",
                    "writer_worktree": str(self.root / f"{state_kind}-writer"),
                    "allowed_paths": ["src"],
                    "writer_argv": ["true"],
                    "test_argv": ["true"],
                    "review_argv": ["true"],
                    "forbidden_paths": [],
                    "runtime_seconds": 600,
                    "memory_max_bytes": None,
                }
                plan = workspace._normalize_create(
                    **create_kwargs,
                    runner=workspace._run,
                    binding_verifier=binding_evidence,
                )
                directory = self.state / plan["workspace_id"]
                directory.mkdir(parents=True, mode=0o700)
                manifest = {
                    **plan,
                    "plan_sha256": workspace._sha256_json(plan),
                    "created_at": workspace._utc(),
                    "updated_at": workspace._utc(),
                    "tasks": {"writer": "writer-task", "tests": None, "review": None},
                    "pane_ids": {},
                    "collection": None,
                    "close_receipt": None,
                }
                workspace._atomic_json(directory / "manifest.json", manifest)
                if state_kind == "failed":
                    workspace._atomic_json(
                        directory / "create-failure.json",
                        {
                            "schema_version": 1,
                            "workspace_id": plan["workspace_id"],
                            "plan_sha256": workspace._sha256_json(plan),
                            "failed_at": workspace._utc(),
                            "writer_task_id": "writer-task",
                            "writer_cancel_confirmed": True,
                            "lease_retained": False,
                            "worktree_preserved": True,
                        },
                    )
                with (
                    mock.patch.object(workspace.operator, "_require_operator_mutation"),
                    mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
                    mock.patch.object(workspace.resources, "list_resources") as leases,
                    mock.patch.object(workspace, "_tmux_has_session") as tmux,
                ):
                    result = workspace.grabowski_agent_workspace_create(**create_kwargs)
                self.assertFalse(result["idempotent"])
                self.assertTrue(result["retry_requires_recovery"])
                self.assertEqual(
                    result["state"],
                    "creation_failed" if state_kind == "failed" else "creation_incomplete",
                )
                leases.assert_not_called()
                tmux.assert_not_called()

    def test_create_retry_rejects_manifest_with_forged_plan_digest(self) -> None:
        create_kwargs = {
            "route_evidence": complete_route_evidence(),
            "binding_kind": "thread_focus",
            "binding_id": "thread-forged-plan",
            "repository": str(self.git.repo),
            "expected_base_head": self.git.base,
            "writer_branch": "feat/forged-plan",
            "writer_worktree": str(self.root / "forged-plan-writer"),
            "allowed_paths": ["src"],
            "writer_argv": ["true"],
            "test_argv": ["true"],
            "review_argv": ["true"],
            "forbidden_paths": [],
            "runtime_seconds": 600,
            "memory_max_bytes": None,
        }
        plan = workspace._normalize_create(
            **create_kwargs,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        directory = self.state / plan["workspace_id"]
        directory.mkdir(parents=True, mode=0o700)
        manifest = {
            **plan,
            "plan_sha256": workspace._sha256_json(plan),
            "commands": {**plan["commands"], "writer": ["false"]},
            "tasks": {"writer": "writer-task", "tests": None, "review": None},
            "pane_ids": {"captain": "%1", "writer": "%2", "tests": "%3", "review": "%4"},
            "collection": None,
            "close_receipt": None,
        }
        workspace._atomic_json(directory / "manifest.json", manifest)
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
        ):
            with self.assertRaisesRegex(workspace.AgentWorkspaceError, "plan digest mismatch"):
                workspace.grabowski_agent_workspace_create(**create_kwargs)

    def test_create_retry_uses_failure_receipt_without_manifest_and_checks_plan_binding(self) -> None:
        create_kwargs = {
            "route_evidence": complete_route_evidence(),
            "binding_kind": "thread_focus",
            "binding_id": "thread-failure-only",
            "repository": str(self.git.repo),
            "expected_base_head": self.git.base,
            "writer_branch": "feat/failure-only",
            "writer_worktree": str(self.root / "failure-only-writer"),
            "allowed_paths": ["src"],
            "writer_argv": ["true"],
            "test_argv": ["true"],
            "review_argv": ["true"],
            "forbidden_paths": [],
            "runtime_seconds": 600,
            "memory_max_bytes": None,
        }
        plan = workspace._normalize_create(
            **create_kwargs,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        directory = self.state / plan["workspace_id"]
        directory.mkdir(parents=True, mode=0o700)
        failure_path = directory / "create-failure.json"
        workspace._atomic_json(
            failure_path,
            {
                "schema_version": 1,
                "workspace_id": plan["workspace_id"],
                "plan_sha256": workspace._sha256_json(plan),
                "failed_at": workspace._utc(),
                "writer_task_id": None,
                "writer_start_attempted": True,
                "writer_task_argv_sha256": "a" * 64,
                "writer_cancel_confirmed": False,
                "lease_retained": True,
                "worktree_preserved": True,
            },
        )
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
        ):
            result = workspace.grabowski_agent_workspace_create(**create_kwargs)
        self.assertEqual(result["state"], "creation_failed")
        self.assertTrue(result["retry_requires_recovery"])
        self.assertEqual(result["failure"]["writer_task_argv_sha256"], "a" * 64)

        payload = json.loads(failure_path.read_text(encoding="utf-8"))
        payload["plan_sha256"] = "b" * 64
        workspace._atomic_json(failure_path, payload)
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
        ):
            with self.assertRaisesRegex(workspace.AgentWorkspaceError, "different plan"):
                workspace.grabowski_agent_workspace_create(**create_kwargs)

    def test_create_retry_rejects_non_private_workspace_directory(self) -> None:
        create_kwargs = {
            "route_evidence": complete_route_evidence(),
            "binding_kind": "thread_focus",
            "binding_id": "thread-open-directory",
            "repository": str(self.git.repo),
            "expected_base_head": self.git.base,
            "writer_branch": "feat/open-directory",
            "writer_worktree": str(self.root / "open-directory-writer"),
            "allowed_paths": ["src"],
            "writer_argv": ["true"],
            "test_argv": ["true"],
            "review_argv": ["true"],
            "forbidden_paths": [],
            "runtime_seconds": 600,
            "memory_max_bytes": None,
        }
        plan = workspace._normalize_create(
            **create_kwargs,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        directory = self.state / plan["workspace_id"]
        directory.mkdir(parents=True, mode=0o700)
        directory.chmod(0o750)
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
        ):
            with self.assertRaisesRegex(PermissionError, "private owner-controlled"):
                workspace.grabowski_agent_workspace_create(**create_kwargs)

    def test_create_failure_retains_lease_when_writer_cancel_is_unconfirmed(self) -> None:
        plan_id, _ = workspace._workspace_identity(
            "thread_focus", "thread-cancel-unknown", self.git.repo, self.git.base
        )
        release = mock.Mock(return_value={"released": []})
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
            mock.patch.object(workspace.resources, "acquire_resources", return_value={"leases": [{}]}),
            mock.patch.object(workspace.resources, "release_resources", release),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_start",
                side_effect=lambda **kwargs: {
                    "task": {
                        "task_id": "writer-task",
                        "host": kwargs["host"],
                        "attempt": 1,
                        "resume_policy": "never",
                        "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                        "cwd": kwargs["cwd"],
                    }
                },
            ),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_cancel",
                side_effect=RuntimeError("cancel outcome unknown"),
            ),
            mock.patch.object(workspace, "_create_tmux", side_effect=RuntimeError("tmux failed")),
        ):
            with self.assertRaisesRegex(RuntimeError, "tmux failed"):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus",
                    binding_id="thread-cancel-unknown",
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/cancel-unknown",
                    writer_worktree=str(self.root / "cancel-unknown-writer"),
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )
        release.assert_not_called()
        failure = json.loads((self.state / plan_id / "create-failure.json").read_text())
        self.assertFalse(failure["writer_cancel_confirmed"])
        self.assertTrue(failure["lease_retained"])
        self.assertIn("cancel outcome unknown", failure["writer_cancel_error"])

    def test_create_failure_retains_worktree_and_lease_when_task_start_outcome_is_unknown(self) -> None:
        plan_id, _ = workspace._workspace_identity(
            "thread_focus", "thread-start-unknown", self.git.repo, self.git.base
        )
        release = mock.Mock(return_value={"released": []})
        worktree = self.root / "start-unknown-writer"
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_verify_bureau_binding", side_effect=binding_evidence),
            mock.patch.object(workspace.resources, "acquire_resources", return_value={"leases": [{}]}),
            mock.patch.object(workspace.resources, "release_resources", release),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_start",
                side_effect=RuntimeError("task start result lost"),
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_cancel") as cancel,
        ):
            with self.assertRaisesRegex(RuntimeError, "task start result lost"):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus",
                    binding_id="thread-start-unknown",
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch="feat/start-unknown",
                    writer_worktree=str(worktree),
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )
        cancel.assert_not_called()
        release.assert_not_called()
        self.assertTrue(worktree.is_dir())
        manifest = workspace._manifest(plan_id)
        writer_intent = manifest["task_start_intents"]["writer"]
        self.assertEqual(writer_intent["role"], "writer")
        self.assertRegex(writer_intent["task_argv_sha256"], workspace.SHA256_RE)
        self.assertEqual(writer_intent["task_host"], workspace.AGENT_WORKSPACE_TASK_HOST)
        self.assertEqual(writer_intent["task_cwd"], str(worktree))
        failure = json.loads((self.state / plan_id / "create-failure.json").read_text())
        self.assertTrue(failure["writer_start_attempted"])
        self.assertRegex(failure["writer_task_argv_sha256"], workspace.SHA256_RE)
        self.assertEqual(failure["writer_task_host"], workspace.AGENT_WORKSPACE_TASK_HOST)
        self.assertEqual(failure["writer_task_cwd"], str(worktree))
        self.assertFalse(failure["writer_cancel_confirmed"])
        self.assertTrue(failure["lease_retained"])
        self.assertIn("start outcome is unknown", failure["writer_cancel_error"])

    def test_writer_worktree_inside_canonical_checkout_is_rejected(self) -> None:
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "outside the canonical checkout"):
            workspace._normalize_create(
                binding_kind="thread_focus",
                binding_id="thread-1",
                repository=str(self.git.repo),
                expected_base_head=self.git.base,
                writer_branch="feat/nested",
                writer_worktree=str(self.git.repo / "nested-worktree"),
                allowed_paths=["src"],
                forbidden_paths=[],
                writer_argv=["true"],
                test_argv=["true"],
                review_argv=["true"],
                runtime_seconds=600,
                memory_max_bytes=None,
                runner=workspace._run,
                binding_verifier=binding_evidence,
            )

    def test_bureau_result_envelope_is_unwrapped_for_live_bindings(self) -> None:
        direct = {"records": [{"record": {"kind": "thread_focus"}}]}
        envelope = {
            "schema_version": 1,
            "result": direct,
            "runtime_identity": {"compatibility": {"status": "compatible"}},
        }
        self.assertEqual(
            workspace._bureau_result_payload(json.dumps(envelope), "test lookup"), direct
        )
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "invalid result envelope"):
            workspace._bureau_result_payload(
                json.dumps({"schema_version": 1, "result": []}), "test lookup"
            )
        stale = {
            "schema_version": 1,
            "result": direct,
            "runtime_identity": {
                "compatibility": {
                    "status": "stale",
                    "mutation_allowed": False,
                    "reason_codes": ["release-registry-identity-mismatch"],
                }
            },
        }
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "not read-compatible"):
            workspace._bureau_result_payload(json.dumps(stale), "test lookup")

    def test_task_argv_identity_matches_task_store_for_unicode(self) -> None:
        argv = ["python3", "-c", "print('Grüße')"]
        self.assertEqual(workspace._task_argv_sha256(argv), command_identity.argv_sha256(argv))
        self.assertNotEqual(workspace._task_argv_sha256(argv), workspace._sha256_json(argv))

    def test_live_thread_focus_binding_requires_one_active_record(self) -> None:
        bureau_bin = self.root / "bureau-bin"
        bureau_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bureau_bin.chmod(0o755)
        payload = {
            "records": [
                {
                    "event_id": 42,
                    "record": {
                        "kind": "thread_focus",
                        "thread_id": "thread-1",
                        "status": "active",
                        "repo": "repo.grabowski",
                        "worker_id": "worker-1",
                        "does_not_establish": ["merge_readiness"],
                    },
                }
            ]
        }
        runner = mock.Mock(
            return_value={
                "returncode": 0,
                "stdout": json.dumps(
                    {
                        "schema_version": 1,
                        "result": payload,
                        "runtime_identity": {"compatibility": {"status": "compatible"}},
                    }
                ),
                "stderr": "",
            }
        )
        with (
            mock.patch.object(workspace, "BUREAU", bureau_bin),
            mock.patch.object(workspace, "BUREAU_ROOT", self.root / "missing-dirty-root"),
        ):
            evidence = workspace._verify_bureau_binding("thread_focus", "thread-1", runner=runner)
        call_cwd, call_argv = runner.call_args.args
        self.assertEqual(call_cwd, bureau_bin.parent)
        self.assertNotIn("--root", call_argv)
        self.assertEqual(evidence["event_id"], 42)
        self.assertEqual(evidence["status"], "active")
        self.assertEqual(evidence["id"], "thread-1")
        self.assertRegex(evidence["evidence_sha256"], workspace.SHA256_RE)

    def test_bureau_task_binding_uses_canonical_runtime_snapshot(self) -> None:
        dirty_root = self.root / "dirty-bureau"
        dirty_task_dir = dirty_root / "registry" / "tasks"
        dirty_task_dir.mkdir(parents=True)
        canonical_root = self.root / "canonical-bureau"
        task_dir = canonical_root / "registry" / "tasks"
        task_dir.mkdir(parents=True)
        bureau_bin = self.root / "bureau-bin"
        bureau_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bureau_bin.chmod(0o755)
        task_id = "TEST-V1-T001"
        task_path = task_dir / f"{task_id}.json"
        task_path.write_text(
            json.dumps({"schema_version": 1, "id": task_id, "title": "Canonical", "state": "ready"}),
            encoding="utf-8",
        )
        (dirty_task_dir / f"{task_id}.json").write_text(
            json.dumps({"schema_version": 1, "id": task_id, "title": "Dirty", "state": "verified"}),
            encoding="utf-8",
        )
        task_path.chmod(0o444)
        canonical_root.chmod(0o555)
        runner = mock.Mock(
            return_value={
                "returncode": 0,
                "stdout": json.dumps(
                    {
                        "schema_version": 1,
                        "result": {"healthy": True},
                        "runtime_identity": {
                            "compatibility": {"status": "canonical-read-only"},
                            "manifest": {
                                "canonical_registry": {
                                    "available": True,
                                    "valid": True,
                                    "root": str(canonical_root),
                                }
                            },
                        },
                    }
                ),
                "stderr": "",
            }
        )
        with (
            mock.patch.object(workspace, "BUREAU", bureau_bin),
            mock.patch.object(workspace, "BUREAU_ROOT", dirty_root),
        ):
            evidence = workspace._verify_bureau_binding("bureau_task", task_id, runner=runner)
            task_path.chmod(0o644)
            task_path.write_text(
                json.dumps({"schema_version": 1, "id": task_id, "title": "Canonical", "state": "verified"}),
                encoding="utf-8",
            )
            task_path.chmod(0o444)
            with self.assertRaisesRegex(workspace.AgentWorkspaceError, "not actionable"):
                workspace._verify_bureau_binding("bureau_task", task_id, runner=runner)
        call_cwd, call_argv = runner.call_args.args
        self.assertEqual(call_cwd, bureau_bin.parent)
        self.assertNotIn("--root", call_argv)
        self.assertEqual(evidence["state"], "ready")
        self.assertEqual(evidence["title"], "Canonical")
        self.assertEqual(evidence["registry_source"], "canonical-runtime-snapshot")
        self.assertRegex(evidence["task_sha256"], workspace.SHA256_RE)

    def test_bureau_task_legacy_direct_json_uses_explicit_root(self) -> None:
        bureau_root = self.root / "legacy-bureau"
        task_dir = bureau_root / "registry" / "tasks"
        task_dir.mkdir(parents=True)
        bureau_bin = self.root / "bureau-bin"
        bureau_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bureau_bin.chmod(0o755)
        task_id = "TEST-V1-T002"
        (task_dir / f"{task_id}.json").write_text(
            json.dumps({"schema_version": 1, "id": task_id, "title": "Legacy", "state": "planned"}),
            encoding="utf-8",
        )
        runner = mock.Mock(
            return_value={"returncode": 0, "stdout": json.dumps({"healthy": True}), "stderr": ""}
        )
        with (
            mock.patch.object(workspace, "BUREAU", bureau_bin),
            mock.patch.object(workspace, "BUREAU_ROOT", bureau_root),
        ):
            evidence = workspace._verify_bureau_binding("bureau_task", task_id, runner=runner)
        self.assertEqual(evidence["registry_source"], "legacy-explicit-root")
        self.assertEqual(evidence["state"], "planned")

    def test_bureau_task_rejects_writable_canonical_snapshot(self) -> None:
        canonical_root = self.root / "writable-canonical"
        (canonical_root / "registry" / "tasks").mkdir(parents=True)
        bureau_bin = self.root / "bureau-bin"
        bureau_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bureau_bin.chmod(0o755)
        runner = mock.Mock(
            return_value={
                "returncode": 0,
                "stdout": json.dumps(
                    {
                        "schema_version": 1,
                        "result": {"healthy": True},
                        "runtime_identity": {
                            "compatibility": {"status": "canonical-read-only"},
                            "manifest": {
                                "canonical_registry": {
                                    "available": True,
                                    "valid": True,
                                    "root": str(canonical_root),
                                }
                            },
                        },
                    }
                ),
                "stderr": "",
            }
        )
        with mock.patch.object(workspace, "BUREAU", bureau_bin):
            with self.assertRaisesRegex(workspace.AgentWorkspaceError, "not immutable"):
                workspace._verify_bureau_binding("bureau_task", "TEST-V1-T003", runner=runner)

    def test_bureau_task_rejects_writable_file_in_immutable_snapshot(self) -> None:
        canonical_root = self.root / "canonical-with-writable-task"
        task_dir = canonical_root / "registry" / "tasks"
        task_dir.mkdir(parents=True)
        task_id = "TEST-V1-T004"
        (task_dir / f"{task_id}.json").write_text(
            json.dumps({"schema_version": 1, "id": task_id, "title": "Writable", "state": "ready"}),
            encoding="utf-8",
        )
        canonical_root.chmod(0o555)
        bureau_bin = self.root / "bureau-bin"
        bureau_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bureau_bin.chmod(0o755)
        runner = mock.Mock(
            return_value={
                "returncode": 0,
                "stdout": json.dumps(
                    {
                        "schema_version": 1,
                        "result": {"healthy": True},
                        "runtime_identity": {
                            "compatibility": {"status": "canonical-read-only"},
                            "manifest": {
                                "canonical_registry": {
                                    "available": True,
                                    "valid": True,
                                    "root": str(canonical_root),
                                }
                            },
                        },
                    }
                ),
                "stderr": "",
            }
        )
        with mock.patch.object(workspace, "BUREAU", bureau_bin):
            with self.assertRaisesRegex(workspace.AgentWorkspaceError, "task file is not immutable"):
                workspace._verify_bureau_binding("bureau_task", task_id, runner=runner)

    def test_clean_writer_without_commit_is_not_a_result(self) -> None:
        manifest = self.manifest()
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_result_missing")
        self.assertTrue(result["worktree_preserved"])

    def test_writer_branch_mismatch_blocks_collection(self) -> None:
        manifest = self.manifest()
        subprocess.run(["git", "checkout", "-b", "feat/other"], cwd=self.git.writer, check=True, stdout=subprocess.PIPE)
        self.git.commit_writer()
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_branch_mismatch")
        self.assertFalse(result["snapshot"]["writer_branch_matches"])

    def test_untracked_symlink_is_rejected_by_workspace_and_role(self) -> None:
        manifest = self.manifest()
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "data.txt").write_text("outside\n", encoding="utf-8")
        (self.git.writer / "src" / "escape").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "symlink"):
            workspace._git_snapshot(manifest, workspace._run)
        with self.assertRaisesRegex(RuntimeError, "symlink"):
            role.current_binding(self.git.writer, self.git.base)

    def test_collect_persists_first_read_only_task_before_second_start_fails(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 6\n", encoding="utf-8")
        calls = 0

        def start(*_args):
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"task_id": "tests-task"}
            raise RuntimeError("review launch failed")

        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_start_role_task", side_effect=start),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            with self.assertRaisesRegex(RuntimeError, "review launch failed"):
                workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        updated = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(updated["tasks"]["tests"], "tests-task")
        self.assertIsNone(updated["tasks"]["review"])
        self.assertIn("frozen_writer", updated)
        review_intent = updated["task_start_intents"]["review"]
        self.assertEqual(review_intent["role"], "review")
        self.assertRegex(review_intent["task_argv_sha256"], workspace.SHA256_RE)
        self.assertEqual(review_intent["task_host"], workspace.AGENT_WORKSPACE_TASK_HOST)
        self.assertEqual(review_intent["task_cwd"], str(self.git.writer))
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"task_id": "writer-task", "state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_start_role_task") as retry_start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            retry = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(retry["state"], "role_start_outcome_unknown")
        self.assertTrue(retry["reconcile_required"])
        retry_start.assert_not_called()

    def test_started_task_must_echo_host_argv_and_cwd_binding(self) -> None:
        argv = ["/usr/bin/true"]
        valid = {
            "task_id": "task-1",
            "host": workspace.AGENT_WORKSPACE_TASK_HOST,
            "argv_sha256": workspace._sha256_json(argv),
            "cwd": str(self.git.repo),
            "attempt": 1,
            "resume_policy": "never",
        }
        self.assertEqual(
            workspace._validate_started_task(
                valid,
                role="writer",
                expected_host=workspace.AGENT_WORKSPACE_TASK_HOST,
                expected_argv=argv,
                expected_cwd=str(self.git.repo),
            ),
            valid,
        )
        for field, value in (
            ("host", "other-host"),
            ("argv_sha256", "0" * 64),
            ("cwd", str(self.root / "other")),
            ("attempt", 2),
            ("resume_policy", "always"),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "task binding mismatch"):
                    workspace._validate_started_task(
                        {**valid, field: value},
                        role="writer",
                        expected_host=workspace.AGENT_WORKSPACE_TASK_HOST,
                        expected_argv=argv,
                        expected_cwd=str(self.git.repo),
                    )

    def test_worktree_cleanup_only_deletes_exact_clean_base_identity(self) -> None:
        exact = self.root / "cleanup-exact"
        subprocess.run(
            ["git", "worktree", "add", "-b", "feat/cleanup-exact", str(exact), self.git.base],
            cwd=self.git.repo,
            check=True,
            stdout=subprocess.PIPE,
        )
        self.assertTrue(
            workspace._remove_created_worktree(
                self.git.repo,
                exact,
                "feat/cleanup-exact",
                self.git.base,
                workspace._run,
            )
        )
        self.assertFalse(exact.exists())

        tree = run(self.git.repo, "git", "rev-parse", f"{self.git.base}^{{tree}}")
        foreign = subprocess.run(
            ["git", "commit-tree", tree, "-p", self.git.base],
            cwd=self.git.repo,
            input="foreign cleanup identity\n",
            text=True,
            check=True,
            stdout=subprocess.PIPE,
        ).stdout.strip()
        subprocess.run(
            ["git", "branch", "feat/cleanup-foreign", foreign],
            cwd=self.git.repo,
            check=True,
        )
        self.assertFalse(
            workspace._remove_created_worktree(
                self.git.repo,
                self.root / "missing-cleanup-foreign",
                "feat/cleanup-foreign",
                self.git.base,
                workspace._run,
            )
        )
        self.assertEqual(
            run(self.git.repo, "git", "rev-parse", "feat/cleanup-foreign"),
            foreign,
        )

    def test_unknown_worktree_mutation_retains_lease_when_identity_drifted(self) -> None:
        plan = workspace._normalize_create(
            binding_kind="thread_focus",
            binding_id="thread-worktree-unknown",
            repository=str(self.git.repo),
            expected_base_head=self.git.base,
            writer_branch="feat/worktree-unknown",
            writer_worktree=str(self.root / "worktree-unknown"),
            allowed_paths=["src"],
            forbidden_paths=[],
            writer_argv=["true"],
            test_argv=["true"],
            review_argv=["true"],
            runtime_seconds=600,
            memory_max_bytes=None,
            runner=workspace._run,
            binding_verifier=binding_evidence,
        )
        release = mock.Mock(return_value={"released": []})

        def uncertain_worktree(*args, **kwargs):
            del args, kwargs
            worktree = Path(plan["writer_worktree"])
            subprocess.run(
                ["git", "worktree", "add", "-b", plan["writer_branch"], str(worktree), self.git.base],
                cwd=self.git.repo,
                check=True,
                stdout=subprocess.PIPE,
            )
            (worktree / "src" / "foreign.py").write_text("foreign = True\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=worktree, check=True)
            subprocess.run(
                ["git", "commit", "-m", "foreign mutation"],
                cwd=worktree,
                check=True,
                stdout=subprocess.PIPE,
            )
            raise RuntimeError("worktree add result lost")

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_normalize_create", return_value=plan),
            mock.patch.object(workspace, "_validate_new_workspace_collisions"),
            mock.patch.object(workspace.resources, "acquire_resources", return_value={"leases": [{}]}),
            mock.patch.object(workspace.resources, "release_resources", release),
            mock.patch.object(workspace, "_checked", side_effect=uncertain_worktree),
        ):
            with self.assertRaisesRegex(RuntimeError, "worktree add result lost"):
                workspace.grabowski_agent_workspace_create(
                    route_evidence=complete_route_evidence(),
                    binding_kind="thread_focus",
                    binding_id="thread-worktree-unknown",
                    repository=str(self.git.repo),
                    expected_base_head=self.git.base,
                    writer_branch=plan["writer_branch"],
                    writer_worktree=plan["writer_worktree"],
                    allowed_paths=["src"],
                    writer_argv=["true"],
                    test_argv=["true"],
                    review_argv=["true"],
                    runtime_seconds=600,
                )
        release.assert_not_called()
        self.assertTrue(Path(plan["writer_worktree"]).is_dir())
        failure = json.loads(
            (self.state / plan["workspace_id"] / "create-failure.json").read_text(encoding="utf-8")
        )
        self.assertTrue(failure["worktree_create_attempted"])
        self.assertFalse(failure["worktree_cleanup_confirmed"])
        self.assertTrue(failure["lease_retained"])

    def test_writer_sandbox_rejects_preexisting_hardlink_inside_writable_scope(self) -> None:
        self.git.add_writer()
        outside = self.root / "outside-hardlink.txt"
        outside.write_text("sensitive\n", encoding="utf-8")
        linked = self.git.writer / "src" / "linked.txt"
        os.link(outside, linked)
        common = Path(run(self.git.writer, "git", "rev-parse", "--git-common-dir"))
        if not common.is_absolute():
            common = (self.git.writer / common).resolve()
        with self.assertRaisesRegex(sandbox.AgentSandboxError, "hardlinked file"):
            sandbox.minimal_sandbox_argv(
                workspace=self.git.writer,
                command=["/usr/bin/python3", "-c", "print('ok')"],
                workspace_writable=True,
                writable_paths=[self.git.writer / "src"],
                git_common_dir=common,
            )

    def test_writer_sandbox_writable_tree_scan_is_bounded(self) -> None:
        self.git.add_writer()
        first = self.git.writer / "src" / "first.txt"
        second = self.git.writer / "src" / "second.txt"
        first.write_text("one\n", encoding="utf-8")
        second.write_text("two\n", encoding="utf-8")
        common = Path(run(self.git.writer, "git", "rev-parse", "--git-common-dir"))
        if not common.is_absolute():
            common = (self.git.writer / common).resolve()
        with mock.patch.object(sandbox, "MAX_WRITABLE_SCOPE_ENTRIES", 1):
            with self.assertRaisesRegex(sandbox.AgentSandboxError, "exceeds 1 entries"):
                sandbox.minimal_sandbox_argv(
                    workspace=self.git.writer,
                    command=["/usr/bin/python3", "-c", "print('ok')"],
                    workspace_writable=True,
                    writable_paths=[self.git.writer / "src"],
                    git_common_dir=common,
                )

    def test_writer_sandbox_exposes_only_worktree_as_writable_host_path(self) -> None:
        self.git.add_writer()
        common = Path(run(self.git.writer, "git", "rev-parse", "--git-common-dir"))
        if not common.is_absolute():
            common = (self.git.writer / common).resolve()
        argv = sandbox.minimal_sandbox_argv(
            workspace=self.git.writer,
            command=["/usr/bin/python3", "-c", "print('ok')"],
            workspace_writable=True,
            writable_paths=[self.git.writer / "src"],
            git_common_dir=common,
        )
        writable = [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv)
            if item == "--bind"
        ]
        self.assertEqual(writable, [(str(self.git.writer / "src"), str(self.git.writer / "src"))])
        self.assertIn((str(self.git.writer), str(self.git.writer)), [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv)
            if item == "--ro-bind"
        ])
        self.assertIn((str(common), str(common)), [
            (argv[index + 1], argv[index + 2])
            for index, item in enumerate(argv)
            if item == "--ro-bind"
        ])
        self.assertNotIn(str(Path.home()), argv)

    def test_lock_rejects_fifo_hardlink_and_non_private_mode(self) -> None:
        for unsafe_kind in ("fifo", "hardlink", "mode"):
            with self.subTest(unsafe_kind=unsafe_kind):
                manifest = self.manifest()
                lock_path = workspace._workspace_dir(manifest["workspace_id"]) / ".lock"
                if lock_path.exists():
                    lock_path.unlink()
                if unsafe_kind == "fifo":
                    os.mkfifo(lock_path, 0o600)
                elif unsafe_kind == "hardlink":
                    target = self.root / "outside-lock"
                    target.write_text("", encoding="utf-8")
                    target.chmod(0o600)
                    os.link(target, lock_path)
                else:
                    lock_path.write_text("", encoding="utf-8")
                    lock_path.chmod(0o640)
                with self.assertRaisesRegex(PermissionError, "owner-controlled private regular file"):
                    workspace._lock(manifest["workspace_id"])
                if unsafe_kind == "hardlink":
                    target.unlink()
                lock_path.unlink()

    def test_lock_times_out_instead_of_waiting_forever(self) -> None:
        workspace_id = self.manifest()["workspace_id"]
        with (
            mock.patch.object(workspace.fcntl, "flock", side_effect=BlockingIOError),
            mock.patch.object(workspace.time, "monotonic", side_effect=[0.0, 11.0]),
            mock.patch.object(workspace.time, "sleep") as sleep_mock,
            mock.patch.object(workspace, "WORKSPACE_LOCK_TIMEOUT_SECONDS", 10.0),
        ):
            with self.assertRaisesRegex(TimeoutError, "lock acquisition timed out"):
                workspace._lock(workspace_id)
        sleep_mock.assert_not_called()

    def test_lock_closes_handle_when_flock_fails(self) -> None:
        workspace_id = self.manifest()["workspace_id"]
        handle = mock.Mock()
        handle.fileno.return_value = 123
        with (
            mock.patch.object(workspace.os, "open", return_value=123),
            mock.patch.object(
                workspace.os,
                "fstat",
                return_value=types.SimpleNamespace(
                    st_mode=workspace.stat.S_IFREG | 0o600,
                    st_nlink=1,
                    st_uid=os.getuid(),
                ),
            ),
            mock.patch.object(workspace, "_fdopen_owned", return_value=handle),
            mock.patch.object(workspace.fcntl, "flock", side_effect=OSError("flock failed")),
        ):
            with self.assertRaisesRegex(OSError, "flock failed"):
                workspace._lock(workspace_id)
        handle.close.assert_called_once_with()

    def test_task_host_binding_rejects_manifest_override(self) -> None:
        manifest = self.manifest()
        manifest["resources"]["task_host"] = "other-host"
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "task host binding"):
            workspace._bound_task_host(manifest)

    def test_fdopen_owned_closes_descriptor_when_wrapper_creation_fails(self) -> None:
        target = self.root / "fdopen-failure.tmp"
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        original_close = os.close
        with (
            mock.patch.object(workspace.os, "fdopen", side_effect=OSError("fdopen failed")),
            mock.patch.object(workspace.os, "close", wraps=original_close) as close_mock,
        ):
            with self.assertRaisesRegex(OSError, "fdopen failed"):
                workspace._fdopen_owned(descriptor, "wb")
        close_mock.assert_called_once_with(descriptor)
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_role_preflight_cache_is_bound_to_exact_snapshot_and_command(self) -> None:
        manifest = self.manifest()
        command = ["/usr/bin/python3", "-m", "json"]
        self.preflight_patch.stop()
        with mock.patch.object(
            workspace.agent_role,
            "toolchain_probe",
            return_value={
                "passed": True,
                "missing_executable": False,
                "missing_python_module": False,
                "failure_classification": "passed",
                "external_agent_profile": None,
            },
        ) as probe:
            first = self.real_role_toolchain_preflight(manifest, "tests", command)
            second = self.real_role_toolchain_preflight(manifest, "tests", command)
            changed = self.real_role_toolchain_preflight(
                manifest, "tests", ["/usr/bin/python3", "-m", "pathlib"]
            )
        self.assertFalse(first["cache"]["hit"])
        self.assertTrue(second["cache"]["hit"] )
        self.assertFalse(changed["cache"]["hit"] )
        self.assertEqual(probe.call_count, 2)

    def test_review_document_wrapper_hashes_raw_output_and_records_normalization(self) -> None:
        raw = b'{"verdict":"PASS","findings":{}}'
        verdict, findings, error, metadata = role.parse_review_document(raw)
        self.assertEqual(verdict, "PASS")
        self.assertEqual(findings, [])
        self.assertIsNone(error)
        self.assertEqual(metadata["review_document_contract"], role.REVIEW_DOCUMENT_CONTRACT)
        self.assertEqual(metadata["review_document_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(
            metadata["review_document_normalizations"],
            ["findings_empty_object_to_empty_list"],
        )
        self.assertEqual(metadata["review_receipt_generated_by"], "grabowski_agent_role")

    def test_role_receipt_writers_cleanup_descriptor_and_temporary_on_fdopen_failure(self) -> None:
        cases = (
            (role, role.write_receipt, "role"),
            (writer, writer._write_receipt, "writer"),
        )
        for module, receipt_writer, name in cases:
            with self.subTest(name=name):
                target = self.root / f"{name}-receipt.json"
                original_close = os.close
                with (
                    mock.patch.object(module.os, "fdopen", side_effect=OSError("fdopen failed")),
                    mock.patch.object(module.os, "close", wraps=original_close) as close_mock,
                ):
                    with self.assertRaisesRegex(OSError, "fdopen failed"):
                        receipt_writer(target, {"schema_version": 1})
                self.assertTrue(close_mock.called)
                self.assertFalse(target.exists())
                self.assertEqual(list(target.parent.glob(f".{target.name}.*.tmp")), [])

    def test_role_receipt_writers_replace_owned_regular_target_and_reject_hardlink(self) -> None:
        cases = (
            (role.write_receipt, "role"),
            (writer._write_receipt, "writer"),
        )
        for receipt_writer, name in cases:
            with self.subTest(name=name):
                target = self.root / f"{name}-existing-receipt.json"
                target.write_text("old\n", encoding="utf-8")
                target.chmod(0o600)
                receipt_writer(target, {"schema_version": 1, "kind": name})
                self.assertEqual(
                    json.loads(target.read_text(encoding="utf-8")),
                    {"schema_version": 1, "kind": name},
                )
                outside = self.root / f"{name}-outside-receipt.json"
                outside.write_text("outside\n", encoding="utf-8")
                outside.chmod(0o600)
                target.unlink()
                os.link(outside, target)
                with self.assertRaisesRegex(PermissionError, "owner-controlled regular file"):
                    receipt_writer(target, {"schema_version": 1})
                target.unlink()
                outside.unlink()

    def test_atomic_bounded_chunks_removes_partial_file_when_limit_is_exceeded(self) -> None:
        target = self.root / "bounded-patch.bin"
        with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "exceeds the safety boundary"):
            workspace._atomic_bounded_chunks(target, iter((b"abc", b"def")), max_bytes=5)
        self.assertFalse(target.exists())
        self.assertEqual(list(target.parent.glob(f".{target.name}.*.tmp")), [])

    def test_materialized_patch_applies_to_base_and_includes_untracked(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 9\n", encoding="utf-8")
        (self.git.writer / "src" / "new.py").write_text("new = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        self.assertTrue(workspace._verify_patch_artifact(result))
        apply_repo = self.root / "apply"
        subprocess.run(["git", "clone", "--no-hardlinks", str(self.git.repo), str(apply_repo)], check=True, stdout=subprocess.PIPE)
        subprocess.run(["git", "checkout", self.git.base], cwd=apply_repo, check=True, stdout=subprocess.PIPE)
        subprocess.run(["git", "apply", result["path"]], cwd=apply_repo, check=True)
        self.assertEqual((apply_repo / "src" / "app.py").read_text(), "value = 9\n")
        self.assertEqual((apply_repo / "src" / "new.py").read_text(), "new = True\n")

    def test_patch_artifact_is_bound_to_workspace_path_and_bounded_metadata(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 10\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        expected_path = workspace._writer_patch_path(manifest)
        self.assertTrue(workspace._verify_patch_artifact(result, expected_path=expected_path))
        outside = self.root / "outside.patch"
        outside.write_bytes(expected_path.read_bytes())
        outside.chmod(0o600)
        redirected = dict(result, path=str(outside))
        self.assertFalse(workspace._verify_patch_artifact(redirected, expected_path=expected_path))
        oversized = dict(result, bytes=workspace.MAX_PATCH_BYTES + 1)
        self.assertFalse(workspace._verify_patch_artifact(oversized, expected_path=expected_path))
        preserved = self.root / "preserved-writer.patch"
        expected_path.replace(preserved)
        expected_path.symlink_to(preserved)
        self.assertFalse(workspace._verify_patch_artifact(result, expected_path=expected_path))
        expected_path.unlink()
        os.link(preserved, expected_path)
        self.assertFalse(workspace._verify_patch_artifact(result, expected_path=expected_path))
        expected_path.unlink()
        os.mkfifo(expected_path, 0o600)
        self.assertFalse(workspace._verify_patch_artifact(result, expected_path=expected_path))
        expected_path.unlink()
        preserved.replace(expected_path)
        expected_path.chmod(0o640)
        self.assertFalse(workspace._verify_patch_artifact(result, expected_path=expected_path))

    def test_pass_receipt_requires_current_bound_task_to_be_completed(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 12\n", encoding="utf-8")
        task_values = iter([{"task_id": "tests-task"}, {"task_id": "review-task"}])
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_start_role_task", side_effect=lambda *_: next(task_values)),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            first = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        snapshot = first["snapshot"]
        for role_name in ("tests", "review"):
            workspace._atomic_json(
                workspace._role_receipt_path(manifest, role_name),
                signed_role_receipt(role_name, manifest, snapshot),
            )

        def task_state(task_id):
            state = "failed" if task_id == "tests-task" else "completed"
            return {"task_id": task_id, "state": state, "terminal": True}

        with (
            mock.patch.object(workspace, "_task_public", side_effect=task_state),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "role_task_receipt_state_mismatch")
        self.assertEqual(result["role"], "tests")
        self.assertEqual(result["receipt_returncode"], 0)

    def test_patch_collection_can_be_success_ready(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 11\n", encoding="utf-8")
        task_values = iter([{"task_id": "tests-task"}, {"task_id": "review-task"}])
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_start_role_task", side_effect=lambda *_: next(task_values)),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            first = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        snapshot = first["snapshot"]
        for role_name in ("tests", "review"):
            workspace._atomic_json(
                workspace._role_receipt_path(manifest, role_name),
                signed_role_receipt(role_name, manifest, snapshot),
            )
        def completed(task_id, *, read_only=False):
            return {"task_id": task_id, "state": "completed", "terminal": True}
        with (
            mock.patch.object(workspace, "_task_public", side_effect=completed),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            second = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(second["state"], "complete")
        updated = workspace._manifest(manifest["workspace_id"])
        with (
            mock.patch.object(workspace, "_task_public", side_effect=completed),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(updated)
        self.assertTrue(status["success_ready"])
        self.assertEqual(status["collection"]["writer_result"]["type"], "patch")

    def test_binary_untracked_patch_is_byte_exact_and_applies(self) -> None:
        manifest = self.manifest()
        payload = bytes(range(256)) + b"\x00\xff\xfe" * 1024
        target = self.git.writer / "src" / "asset.bin"
        target.write_bytes(payload)
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        apply_repo = self.root / "binary-apply"
        subprocess.run(["git", "clone", "--no-hardlinks", str(self.git.repo), str(apply_repo)], check=True, stdout=subprocess.PIPE)
        subprocess.run(["git", "checkout", self.git.base], cwd=apply_repo, check=True, stdout=subprocess.PIPE)
        subprocess.run(["git", "apply", result["path"]], cwd=apply_repo, check=True)
        self.assertEqual((apply_repo / "src" / "asset.bin").read_bytes(), payload)

    def test_nul_delimited_changed_paths_preserve_spaces_tabs_and_newlines(self) -> None:
        manifest = self.manifest()
        relative = "src/name with space\tand-newline\n.py"
        (self.git.writer / relative).write_text("value = 1\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        self.assertIn(relative, snapshot["changed_paths"])
        self.assertTrue(snapshot["scope_passed"])

    def test_bounded_capture_does_not_limit_child_file_size(self) -> None:
        target = self.root / "large-output-artifact.bin"
        command = [
            sys.executable,
            "-c",
            f"from pathlib import Path; Path({str(target)!r}).write_bytes(b'x' * (20 * 1024 * 1024)); print('ok')",
        ]
        captured = sandbox.run_bounded_capture(command, stdout_limit=1024, stderr_limit=1024)
        self.assertEqual(captured.returncode, 0)
        self.assertFalse(captured.output_limit_exceeded)
        self.assertEqual(target.stat().st_size, 20 * 1024 * 1024)

    def test_bounded_capture_kills_descendants_after_group_leader_exits(self) -> None:
        marker_path = self.root / "escaped-child.marker"
        child_code = (
            "import time; from pathlib import Path; "
            f"time.sleep(0.4); Path({str(marker_path)!r}).write_text('escaped')"
        )
        parent_code = (
            "import subprocess, sys; "
            "subprocess.Popen([sys.executable, '-c', " + repr(child_code) + "], "
            "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            "print('leader-exited')"
        )
        captured = sandbox.run_bounded_capture(
            [sys.executable, "-c", parent_code],
            stdout_limit=1024,
            stderr_limit=1024,
        )
        self.assertEqual(captured.returncode, 0)
        time.sleep(0.7)
        self.assertFalse(marker_path.exists())

    def test_bounded_capture_kills_output_overflow(self) -> None:
        captured = sandbox.run_bounded_capture(
            [sys.executable, "-c", "import os; os.write(1, b'x' * 65536)"],
            stdout_limit=1024,
            stderr_limit=1024,
        )
        self.assertTrue(captured.stdout_limit_exceeded)
        self.assertNotEqual(captured.returncode, 0)

    def test_missing_bwrap_blocks_execution_but_not_argv_construction(self) -> None:
        argv = role.sandbox_argv(self.git.repo, ["python3", "-c", "print('ok')"])
        self.assertTrue(argv)
        with mock.patch.object(sandbox, "BWRAP", self.root / "missing-bwrap"):
            with self.assertRaisesRegex(sandbox.AgentSandboxError, "bubblewrap unavailable"):
                sandbox.require_bwrap()

    def test_collect_detects_writer_change_during_patch_freeze(self) -> None:
        manifest = self.manifest()
        target = self.git.writer / "src" / "app.py"
        target.write_text("value = 12\n", encoding="utf-8")
        original = workspace._materialize_writer_patch

        def racing_materialize(*args, **kwargs):
            result = original(*args, **kwargs)
            target.write_text("value = 13\n", encoding="utf-8")
            return result

        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_materialize_writer_patch", side_effect=racing_materialize),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_changed_during_freeze")
        self.assertNotEqual(result["snapshot_before"]["diff_sha256"], result["snapshot_after"]["diff_sha256"])

    def test_collect_detects_writer_change_after_immediate_freeze_check(self) -> None:
        manifest = self.manifest()
        target = self.git.writer / "src" / "app.py"
        target.write_text("value = 120\n", encoding="utf-8")
        original_snapshot = workspace._git_snapshot
        calls = 0

        def delayed_change(*args, **kwargs):
            nonlocal calls
            calls += 1
            result = original_snapshot(*args, **kwargs)
            if calls == 2:
                target.write_text("value = 121\n", encoding="utf-8")
            return result

        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_git_snapshot", side_effect=delayed_change),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_changed_during_freeze")
        self.assertNotEqual(result["snapshot_before"]["diff_sha256"], result["snapshot_after"]["diff_sha256"])
        self.assertGreaterEqual(calls, 3)

    def test_collect_returns_structured_role_receipt_binding_mismatch(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 14\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": workspace._materialize_writer_patch(manifest, snapshot, workspace._run),
        }
        workspace._write_manifest(manifest)
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "tests"),
            signed_role_receipt("tests", manifest, snapshot, expected_diff_sha256="0" * 64),
        )
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "review"),
            signed_role_receipt("review", manifest, snapshot),
        )
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "role_receipt_binding_mismatch")
        self.assertEqual(result["role"], "tests")

    def test_root_git_metadata_cannot_be_writer_scope(self) -> None:
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "Git metadata"):
            workspace._normalize_create(
                binding_kind="thread_focus",
                binding_id="thread-1",
                repository=str(self.git.repo),
                expected_base_head=self.git.base,
                writer_branch="feat/git-scope",
                writer_worktree=str(self.root / "git-scope-writer"),
                allowed_paths=[".git"],
                forbidden_paths=[],
                writer_argv=["true"],
                test_argv=["true"],
                review_argv=["true"],
                runtime_seconds=600,
                memory_max_bytes=None,
                runner=workspace._run,
                binding_verifier=binding_evidence,
            )

    def test_untracked_hardlink_is_rejected_by_workspace_and_role(self) -> None:
        manifest = self.manifest()
        outside = self.root / "outside-hardlink.bin"
        outside.write_bytes(b"outside")
        os.link(outside, self.git.writer / "src" / "hardlink.bin")
        with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "hardlinked"):
            workspace._git_snapshot(manifest, workspace._run)
        with self.assertRaisesRegex(RuntimeError, "hardlinked"):
            role.current_binding(self.git.writer, self.git.base)

    def test_tampered_writer_receipt_blocks_collection(self) -> None:
        manifest = self.manifest()
        path = workspace._role_receipt_path(manifest, "writer")
        receipt = workspace._load_json(path)
        receipt["returncode"] = 7
        workspace._atomic_json(path, receipt)
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "writer_receipt_invalid")

    def test_tampered_role_receipt_blocks_collection(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("value = 15\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": workspace._materialize_writer_patch(manifest, snapshot, workspace._run),
        }
        workspace._write_manifest(manifest)
        tests_receipt = signed_role_receipt("tests", manifest, snapshot)
        tests_receipt["returncode"] = 9
        workspace._atomic_json(workspace._role_receipt_path(manifest, "tests"), tests_receipt)
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "review"),
            signed_role_receipt("review", manifest, snapshot),
        )
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "role_receipt_integrity_mismatch")
        self.assertEqual(result["role"], "tests")

    def test_tampered_collection_blocks_status_and_close(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(manifest, {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "tests": {"status": "passed"},
            "review": {"status": "passed", "verdict": "PASS", "findings": []},
        })
        manifest["collection"] = dict(collection)
        manifest["collection"]["tests"] = {"status": "failed"}
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        self.assertFalse(status["collection_integrity"]["valid"])
        self.assertFalse(status["closeable"])
        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(workspace.AgentWorkspaceError, "integrity"):
                workspace.grabowski_agent_workspace_close(
                    manifest["workspace_id"],
                    snapshot["writer_head"],
                    snapshot["diff_sha256"],
                    collection["result_sha256"],
                )

    def test_safe_git_environment_disables_executable_helpers(self) -> None:
        environment = sandbox.safe_git_environment(
            {
                "HOME": str(self.root),
                "OTEL_EXPORTER_OTLP_HEADERS": "x-flowlines-api-key=fixture-secret",
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS": "x-flowlines-api-key=trace-secret",
                "OTEL_EXPORTER_OTLP_ENDPOINT": "https://api.flowlines.ai?a=b",
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": (
                    "https://api.flowlines.ai/v1/traces?a=b"
                ),
            }
        )
        pairs = {
            environment[f"GIT_CONFIG_KEY_{index}"]: environment[f"GIT_CONFIG_VALUE_{index}"]
            for index in range(int(environment["GIT_CONFIG_COUNT"]))
        }
        self.assertEqual(pairs["core.hooksPath"], "/dev/null")
        self.assertEqual(pairs["core.fsmonitor"], "false")
        self.assertEqual(environment["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertEqual(environment["GIT_ALLOW_PROTOCOL"], "ssh:https:file")
        self.assertEqual(environment["GIT_TERMINAL_PROMPT"], "0")
        self.assertNotIn("OTEL_EXPORTER_OTLP_HEADERS", environment)
        self.assertNotIn("OTEL_EXPORTER_OTLP_TRACES_HEADERS", environment)
        self.assertNotIn("OTEL_EXPORTER_OTLP_ENDPOINT", environment)
        self.assertNotIn("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", environment)

    def test_workspace_git_runner_does_not_execute_post_checkout_hook(self) -> None:
        hook = self.git.repo / ".git" / "hooks" / "post-checkout"
        marker_path = self.root / "hook-executed"
        hook.write_text(f"#!/bin/sh\necho executed > {marker_path}\n", encoding="utf-8")
        hook.chmod(0o755)
        target = self.root / "safe-hook-worktree"
        result = workspace._run(
            self.git.repo,
            ["git", "worktree", "add", "-b", "feat/no-hook", str(target), self.git.base],
        )
        self.assertEqual(result["returncode"], 0, result["stderr"])
        self.assertTrue(target.is_dir())
        self.assertFalse(marker_path.exists())

    def test_workspace_git_runner_disables_fsmonitor_command(self) -> None:
        marker_path = self.root / "fsmonitor-executed"
        monitor = self.root / "fsmonitor.sh"
        monitor.write_text(
            f"#!/bin/sh\necho executed > {marker_path}\nprintf '\n'\n",
            encoding="utf-8",
        )
        monitor.chmod(0o755)
        subprocess.run(
            ["git", "config", "core.fsmonitor", str(monitor)],
            cwd=self.git.repo,
            check=True,
        )
        result = workspace._run(
            self.git.repo,
            ["git", "status", "--porcelain=v1", "--untracked-files=all"],
        )
        self.assertEqual(result["returncode"], 0, result["stderr"])
        self.assertFalse(marker_path.exists())

    def test_runtime_sandbox_argv_uses_validated_resolved_binary(self) -> None:
        binary = self.root / "bwrap-real"
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
        with mock.patch.object(sandbox, "BWRAP", binary):
            argv = sandbox.runtime_sandbox_argv(["/untrusted/bwrap", "--version"])
        self.assertEqual(argv[0], str(binary.resolve()))
        self.assertEqual(argv[1:], ["--version"])

    def test_bounded_capture_does_not_wait_for_detached_pipe_holder(self) -> None:
        started = time.monotonic()
        captured = sandbox.run_bounded_capture(
            [
                sys.executable,
                "-c",
                "import os,time; pid=os.fork(); os._exit(0) if pid else (time.sleep(30), os._exit(0))",
            ],
            stdout_limit=1024,
            stderr_limit=1024,
        )
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(captured.returncode, 0)

    def test_load_json_rejects_oversized_state_file(self) -> None:
        path = self.state / "oversized.json"
        path.write_bytes(b"{" + b" " * workspace.MAX_STATE_JSON_BYTES + b"}")
        path.chmod(0o600)
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "exceeds"):
            workspace._load_json(path)

    def test_load_json_binds_metadata_and_payload_to_one_private_regular_inode(self) -> None:
        target = self.state / "state.json"
        workspace._atomic_json(target, {"schema_version": 1})
        self.assertEqual(workspace._load_json(target), {"schema_version": 1})

        target.chmod(0o640)
        with self.assertRaisesRegex(PermissionError, "unsafe workspace state path"):
            workspace._load_json(target)
        target.chmod(0o600)

        outside = self.state / "outside-state.json"
        outside.write_text('{"schema_version": 1}\n', encoding="utf-8")
        outside.chmod(0o600)
        target.unlink()
        os.link(outside, target)
        with self.assertRaisesRegex(PermissionError, "unsafe workspace state path"):
            workspace._load_json(target)
        target.unlink()
        outside.unlink()

        os.mkfifo(target, 0o600)
        with self.assertRaisesRegex(PermissionError, "unsafe workspace state path"):
            workspace._load_json(target)
        target.unlink()

        target.symlink_to(self.state / "missing-state.json")
        with self.assertRaisesRegex(PermissionError, "unsafe workspace state path"):
            workspace._load_json(target)

    def test_pane_command_binds_workspace_environment_explicitly(self) -> None:
        with mock.patch.dict("os.environ", {"PYTHONPATH": "/tmp/source"}, clear=False):
            command = workspace._pane_command("gaw-test-pane-12345678", "captain")
        self.assertIn("GRABOWSKI_AGENT_WORKSPACE_ROOT=", command)
        self.assertIn("GRABOWSKI_TMUX_BIN=", command)
        self.assertIn("PYTHONPATH=/tmp/source", command)
        self.assertIn("gaw-test-pane-12345678", command)
        self.assertTrue(command.endswith("captain"))

    def test_created_pane_id_requires_exact_tmux_identifier(self) -> None:
        self.assertEqual(
            workspace._created_pane_id(
                {"returncode": 0, "stdout": "%42\n", "stderr": ""},
                "tmux",
            ),
            "%42",
        )
        for value in ("%abc", "%1 extra", "pane-1", "%"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "valid pane id"):
                    workspace._created_pane_id(
                        {"returncode": 0, "stdout": value + "\n", "stderr": ""},
                        "tmux",
                    )

    def test_tmux_creation_cleans_owned_session_when_first_pane_receipt_is_invalid(self) -> None:
        manifest = self.manifest()
        commands: list[list[str]] = []

        def tmux(argv: list[str], *, timeout: int = 30):
            del timeout
            commands.append(argv)
            if argv[0] == "new-session":
                return {"returncode": 0, "stdout": "not-a-pane-id\n", "stderr": ""}
            if argv[0] == "kill-session":
                return {"returncode": 0, "stdout": "", "stderr": ""}
            raise AssertionError(argv)

        with (
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_tmux_result", side_effect=tmux),
        ):
            with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "valid pane id"):
                workspace._create_tmux(manifest)
        self.assertEqual(commands[-1], ["kill-session", "-t", manifest["session_name"]])

    def test_tmux_creation_records_role_specific_pane_ids(self) -> None:
        manifest = self.manifest()
        created = iter(["%11", "%12", "%13", "%14"])
        commands: list[list[str]] = []

        def tmux(argv: list[str], *, timeout: int = 30):
            del timeout
            commands.append(argv)
            if argv[0] in {"new-session", "split-window"}:
                return {"returncode": 0, "stdout": next(created) + "\n", "stderr": ""}
            if argv[0] == "list-panes":
                return {"returncode": 0, "stdout": "%11\n%12\n%13\n%14\n", "stderr": ""}
            return {"returncode": 0, "stdout": "", "stderr": ""}

        with (
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_tmux_result", side_effect=tmux),
        ):
            panes = workspace._create_tmux(manifest)
        self.assertEqual(
            panes,
            {"captain": "%11", "writer": "%12", "tests": "%13", "review": "%14"},
        )
        starts = [argv for argv in commands if argv[0] in {"new-session", "split-window"}]
        self.assertIn("captain", starts[0][-1])
        self.assertIn("writer", starts[1][-1])
        self.assertIn("tests", starts[2][-1])
        self.assertIn("review", starts[3][-1])

    def test_collect_blocks_missing_toolchain_preflight_without_consuming_attempt(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        manifest["commands"]["tests"] = ["python3", "-m", "pytest"]
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(
                workspace,
                "_role_toolchain_preflight",
                side_effect=missing_module_preflight,
            ),
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "role_toolchain_preflight_failed")
        self.assertEqual(result["role"], "tests")
        self.assertTrue(result["preflight"]["missing_python_module"])
        self.assertEqual(result["preflight"]["declared_python_module"], "pytest")
        self.assertFalse(result["preflight"]["missing_executable"])
        start.assert_not_called()
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertIsNone(persisted["tasks"]["tests"])
        self.assertEqual(persisted.get("task_start_intents", {}), {})
        self.assertEqual(len(persisted["role_preflight_blocks"]["tests"]), 1)
        self.assertFalse((self.state / manifest["workspace_id"] / "tests-receipt.json").exists())

    def test_collect_reuses_unchanged_failed_preflight_without_reprobing(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        manifest["commands"]["tests"] = ["python3", "-m", "pytest"]
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(
                workspace,
                "_role_toolchain_preflight",
                side_effect=missing_module_preflight,
            ) as preflight,
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            first = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
            second = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(first["state"], "role_toolchain_preflight_failed")
        self.assertEqual(second["state"], "role_toolchain_preflight_cached_failure")
        self.assertTrue(second["retry_required"])
        self.assertEqual(second["retry_tool"], "grabowski_agent_workspace_role_retry")
        self.assertEqual(preflight.call_count, 1)
        start.assert_not_called()
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(len(persisted["role_preflight_blocks"]["tests"]), 1)

    def test_role_retry_starts_with_replacement_command_after_preflight_block_and_preserves_attempt_one(
        self,
    ) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        manifest["commands"]["tests"] = ["python3", "-m", "pytest"]
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(
                workspace,
                "_role_toolchain_preflight",
                side_effect=missing_module_preflight,
            ),
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            blocked = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(blocked["state"], "role_toolchain_preflight_failed")
        start.assert_not_called()

        def fake_task_start(**kwargs):
            return {
                "task": {
                    "task_id": "tests-retry-task",
                    "host": kwargs["host"],
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=fake_task_start),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            retried = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(retried["state"], "retry_started")
        self.assertEqual(retried["attempt"], 1)
        self.assertEqual(retried["task"]["task_id"], "tests-retry-task")
        self.assertEqual(retried["attempt_record"]["retry_reason"], "toolchain_preflight_blocked")
        self.assertEqual(
            retried["attempt_record"]["previous_failure_classification"],
            "toolchain_preflight_blocked",
        )
        self.assertEqual(retried["attempt_record"]["selected_final_attempt"], 1)
        self.assertEqual(retried["attempt_record"]["new_task_id"], "tests-retry-task")
        self.assertIsNone(retried["attempt_record"]["previous_task_id"])
        self.assertIsNone(retried["attempt_record"]["previous_receipt_sha256"])

        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(persisted["tasks"]["tests"], "tests-retry-task")
        self.assertEqual(persisted["role_final_attempt"]["tests"], 1)
        self.assertEqual(persisted["role_retries"]["tests"]["count"], 1)
        self.assertEqual(len(persisted["role_preflight_blocks"]["tests"]), 1)
        retry_preflight = persisted["role_attempt_preflights"]["tests"]["1"]
        self.assertEqual(
            retry_preflight["command_sha256"],
            workspace._sha256_json(["python3", "-m", "unittest"]),
        )
        self.assertTrue(retry_preflight["passed"])
        self.assertIsInstance(retry_preflight["environment"], dict)
        self.assertEqual(persisted.get("task_start_intents", {}), {})
        self.assertFalse((self.state / manifest["workspace_id"] / "tests-receipt.json").exists())
        self.assertFalse(
            workspace._role_receipt_path(manifest, "tests", attempt=1).exists()
        )

        # A second retry attempt for the same role must be refused once the budget is spent.
        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "tests-retry-task", "state": "running", "terminal": False}),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as second_start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            second = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(second["state"], "role_running")
        second_start.assert_not_called()

    def test_collect_completes_using_retried_command_receipt(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        manifest["commands"]["tests"] = ["python3", "-m", "pytest"]
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(
                workspace,
                "_role_toolchain_preflight",
                side_effect=missing_module_preflight,
            ),
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "writer-task", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.tasks, "grabowski_task_start"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])

        replacement = ["python3", "-m", "unittest"]

        def fake_task_start(**kwargs):
            return {
                "task": {
                    "task_id": "tests-retry-task",
                    "host": kwargs["host"],
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=fake_task_start),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            workspace.grabowski_agent_workspace_role_retry(manifest["workspace_id"], "tests", replacement)

        manifest = workspace._manifest(manifest["workspace_id"])
        manifest["tasks"]["review"] = "review-task"
        workspace._write_manifest(manifest)
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        tests_receipt = signed_role_receipt(
            "tests", manifest, snapshot, argv_sha256=workspace._sha256_json(replacement)
        )
        review_receipt = signed_role_receipt("review", manifest, snapshot)
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "tests", attempt=1), tests_receipt
        )
        workspace._atomic_json(workspace._role_receipt_path(manifest, "review"), review_receipt)

        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "complete")
        self.assertEqual(result["result"]["tests"]["status"], "passed")
        candidate = result["result"]["candidate_manifest"]
        self.assertEqual(result["result"]["candidate_id"], candidate["candidate_id"])
        self.assertNotIn("lane_id", candidate)
        self.assertEqual(result["result"]["verification_summary"]["outcome"], "PASS")
        self.assertEqual(
            {item["candidate_id"] for item in result["result"]["verification_receipts"]},
            {candidate["candidate_id"]},
        )
        self.assertEqual(
            result["result"]["verification_summary"]["candidate_id"],
            candidate["candidate_id"],
        )
        self.assertEqual(
            set(result["result"]["verification_summary"]["observed_verifiers"]),
            {"review", "tests"},
        )
        tests_verification = next(
            item
            for item in result["result"]["verification_receipts"]
            if item["verifier_kind"] == "tests"
        )
        self.assertEqual(
            tests_verification["toolchain_identity"]["source"],
            "workspace-role-preflight-v1",
        )
        self.assertEqual(
            tests_verification["toolchain_identity"]["command_sha256"],
            workspace._sha256_json(replacement),
        )
        self.assertIsNotNone(
            tests_verification["toolchain_identity"]["environment_sha256"]
        )
        for key in ("candidate", "tests", "review"):
            if key == "candidate":
                path = Path(result["result"]["candidate_receipt"]["path"])
            else:
                path = Path(result["result"]["verification_references"][key]["path"])
                self.assertEqual(
                    result["result"]["verification_references"][key]["verifier_attempt"],
                    1,
                )
            self.assertTrue(path.is_file())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotIn("summary", result["result"]["verification_references"])
        checklist_items = {item["item"] for item in result["external_closeout_checklist"]}
        self.assertEqual(
            checklist_items,
            {
                "pr_integration_truth",
                "bureau_task_reconciliation",
                "workspace_lease_release",
                "writer_worktree_archive_or_cleanup",
                "operator_final_summary",
            },
        )
        self.assertTrue(all(item["status"] == "unknown" for item in result["external_closeout_checklist"]))

    def test_collect_blocks_valid_same_round_candidate_drift_before_verifiers(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": writer_result,
            "frozen_at": "test",
        }
        workspace._write_manifest(manifest)
        writer_receipt = workspace._role_receipt(manifest, "writer")
        self.assertIsInstance(writer_receipt, dict)
        candidate, reference = workspace._persist_candidate_evidence(
            manifest,
            snapshot,
            writer_result,
            writer_receipt,
        )
        other_patch = "0" * 64
        other = workspace.candidate_verification.build_candidate_manifest(
            workspace_id=candidate["workspace_id"],
            round_number=candidate["round"],
            base_head=candidate["base_head"],
            patch_sha256=other_patch,
            untracked_manifest_sha256=candidate["untracked_manifest_sha256"],
            scope_evidence_sha256=candidate["scope_evidence_sha256"],
            resulting_tree_sha256=workspace.candidate_verification.derive_resulting_tree_sha256(
                base_head=candidate["base_head"],
                patch_sha256=other_patch,
                untracked_manifest_sha256=candidate["untracked_manifest_sha256"],
            ),
            writer_evidence_sha256=candidate["writer_evidence_sha256"],
        )
        workspace._atomic_json(Path(reference["path"]), other)
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"task_id": "writer-task", "state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "candidate_evidence_invalid")
        self.assertIn("same-round receipt changed", result["error"])
        start.assert_not_called()

    def test_verification_retry_uses_attempt_specific_immutable_slot_for_same_candidate(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        writer_receipt = workspace._role_receipt(manifest, "writer")
        self.assertIsInstance(writer_receipt, dict)
        candidate, _reference = workspace._persist_candidate_evidence(
            manifest, snapshot, writer_result, writer_receipt
        )
        first_tests = signed_role_receipt(
            "tests",
            manifest,
            snapshot,
            returncode=1,
            failure_classification="environment_toolchain_failure",
        )
        review = signed_role_receipt("review", manifest, snapshot)
        first_receipts, first_summary, first_refs = workspace._persist_verification_evidence(
            manifest,
            candidate,
            test_receipt=first_tests,
            review_receipt=review,
        )
        self.assertEqual(first_summary["outcome"], "INDETERMINATE")
        self.assertEqual(first_summary["verifier_attempts"], {"review": 1, "tests": 1})
        first_path = Path(first_refs["tests"]["path"])
        first_bytes = first_path.read_bytes()
        self.assertEqual(first_refs["tests"]["verifier_attempt"], 1)
        self.assertEqual(first_receipts[0]["candidate_id"], candidate["candidate_id"])

        replacement = ["python3", "-m", "unittest"]
        replacement_sha256 = workspace._sha256_json(replacement)
        manifest["role_final_attempt"] = {"tests": 2, "review": 1}
        manifest["role_attempt_preflights"] = {
            "tests": {
                "2": {
                    "role": "tests",
                    "command_sha256": replacement_sha256,
                    "checked_at": "2026-08-16T12:00:00+00:00",
                    "sandbox": workspace.agent_role.SANDBOX_LABEL,
                    "passed": True,
                    "failure_classification": None,
                    "resolved_executable": "/usr/bin/python3",
                    "environment": {"environment_sha256": "b" * 64},
                }
            }
        }
        second_tests = signed_role_receipt(
            "tests",
            manifest,
            snapshot,
            argv_sha256=replacement_sha256,
        )
        second_receipts, second_summary, second_refs = workspace._persist_verification_evidence(
            manifest,
            candidate,
            test_receipt=second_tests,
            review_receipt=review,
        )
        self.assertEqual(second_summary["outcome"], "PASS")
        self.assertEqual(second_summary["verifier_attempts"], {"review": 1, "tests": 2})
        second_path = Path(second_refs["tests"]["path"])
        self.assertNotEqual(first_path, second_path)
        self.assertTrue(second_path.is_file())
        self.assertEqual(first_path.read_bytes(), first_bytes)
        self.assertEqual(second_refs["tests"]["verifier_attempt"], 2)
        self.assertEqual(second_receipts[0]["candidate_id"], candidate["candidate_id"])
        self.assertEqual(
            second_receipts[0]["toolchain_identity"]["source"],
            "workspace-role-preflight-v1",
        )
        self.assertEqual(
            second_receipts[0]["toolchain_identity"]["environment_sha256"],
            "b" * 64,
        )
        self.assertEqual(
            second_receipts[0]["toolchain_identity"]["resolved_executable"],
            "/usr/bin/python3",
        )
        self.assertEqual(first_receipts[1], second_receipts[1])

    def test_verification_attempt_preflight_command_drift_fails_closed(self) -> None:
        manifest = self.manifest()
        receipt = {
            "argv_sha256": "a" * 64,
        }
        manifest["role_attempt_preflights"] = {
            "tests": {
                "2": {
                    "command_sha256": "b" * 64,
                }
            }
        }
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "preflight command drift"
        ):
            workspace._role_toolchain_identity_for_receipt(
                manifest, "tests", receipt, verifier_attempt=2
            )

    def test_role_retry_blocks_unresolved_retry_start_intent_before_second_start(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": workspace._materialize_writer_patch(
                manifest, snapshot, workspace._run
            ),
        }
        manifest["tasks"]["tests"] = "tests-task-1"
        manifest["role_preflight_blocks"] = {
            "tests": [
                {
                    "failure_classification": "environment_toolchain_failure",
                    "attempt": None,
                    "attempt_consumed": False,
                }
            ]
        }
        intent = {
            "role": "tests",
            "kind": "retry",
            "attempt": 1,
            "task_argv_sha256": "a" * 64,
        }
        manifest["task_start_intents"] = {"tests": intent}
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "role_start_outcome_unknown")
        self.assertTrue(result["reconcile_required"])
        self.assertEqual(result["task_start_intent"], intent)
        start.assert_not_called()
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(persisted["task_start_intents"]["tests"], intent)

        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(persisted)
        self.assertEqual(
            status["role_retry"]["tests"]["classification"],
            "role_start_outcome_unknown",
        )
        self.assertFalse(status["role_retry"]["tests"]["eligible"])
        self.assertEqual(status["recommended_next_action"], "reconcile_role_start_outcome")

        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            collection = workspace.grabowski_agent_workspace_collect(
                manifest["workspace_id"]
            )
        self.assertEqual(collection["state"], "role_start_outcome_unknown")
        self.assertEqual(collection["task_start_intents"], {"tests": intent})
        self.assertTrue(collection["reconcile_required"])

    def test_role_retry_blocks_existing_attempt_receipt_before_task_start(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        manifest["role_preflight_blocks"] = {
            "tests": [
                {
                    "failure_classification": "environment_toolchain_failure",
                    "attempt": None,
                    "attempt_consumed": False,
                }
            ]
        }
        workspace._write_manifest(manifest)
        receipt_path = workspace._role_receipt_path(manifest, "tests", attempt=1)
        receipt_path.write_text("orphan receipt\n", encoding="utf-8")
        receipt_path.chmod(0o600)
        before = receipt_path.read_bytes()
        with (
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "attempt_receipt_already_exists")
        self.assertEqual(result["attempt"], 1)
        self.assertEqual(receipt_path.read_bytes(), before)
        start.assert_not_called()

    def test_role_retry_blocks_on_semantic_test_failure(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": writer_result,
        }
        manifest["tasks"]["tests"] = "tests-task-1"
        workspace._write_manifest(manifest)
        receipt = signed_role_receipt("tests", manifest, snapshot, returncode=1)
        workspace._atomic_json(workspace._role_receipt_path(manifest, "tests"), receipt)

        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "tests-task-1", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "semantic_test_failure")
        self.assertEqual(result["returncode"], 1)
        start.assert_not_called()

    def test_pending_controller_review_refuses_synthetic_retry_pass(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "review_pending = True\\n", encoding="utf-8",
        )
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(
            manifest, snapshot, workspace._run,
        )
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": writer_result,
        }
        manifest["commands"]["review"] = list(
            workspace.CONTROLLER_SELF_REVIEW_PENDING_ARGV
        )
        workspace._write_manifest(manifest)
        classification, detail = workspace._role_retry_classification(
            manifest, "review", manifest["frozen_writer"],
        )
        self.assertEqual(classification, "eligible")
        self.assertEqual(detail["prior_failure_classification"], "controller_self_review_pending")
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as started,
        ):
            blocked = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "review",
                ["python3", "-c", "print('PASS')"],
            )
        self.assertEqual(blocked["state"], "authentic_review_route_required")
        self.assertEqual(blocked["retry_status"], "blocked")
        self.assertFalse(blocked["review_task_started"])
        started.assert_not_called()
        self.assertIsNone(workspace._manifest(manifest["workspace_id"])["tasks"]["review"])

    def test_pending_controller_second_review_retry_still_refuses_synthetic_pass(self) -> None:
        # A genuine reviewer may fail for environmental reasons. An additional
        # retry must not turn that failure into a caller-selected Python PASS.
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "review_pending = True\n", encoding="utf-8",
        )
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": workspace._materialize_writer_patch(
                manifest, snapshot, workspace._run,
            ),
        }
        manifest["commands"]["review"] = list(
            workspace.CONTROLLER_SELF_REVIEW_PENDING_ARGV
        )
        manifest["tasks"]["review"] = "authentic-review-toolchain-failure"
        workspace._write_manifest(manifest)
        receipt = signed_role_receipt(
            "review", manifest, snapshot, returncode=127,
            verdict="INVALID",
            failure_classification="environment_toolchain_failure",
        )
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "review"), receipt,
        )
        replacement = ["python3", "-c", "print('PASS')"]

        def fake_task_start(**kwargs):
            return {"task": {
                "task_id": "synthetic-review-task-2",
                "host": kwargs["host"], "attempt": 1,
                "resume_policy": "never",
                "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                "cwd": kwargs["cwd"],
            }}

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace, "_task_public",
                return_value={
                    "task_id": manifest["tasks"]["review"],
                    "state": "failed", "terminal": True,
                },
            ),
            mock.patch.object(
                workspace, "_role_toolchain_preflight",
                return_value=passing_toolchain_preflight(
                    manifest, "review", replacement,
                ),
            ),
            mock.patch.object(
                workspace.tasks, "grabowski_task_start",
                side_effect=fake_task_start,
            ) as started,
        ):
            blocked = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "review", replacement,
            )
        self.assertEqual(blocked["state"], "authentic_review_route_required")
        self.assertEqual(blocked["retry_status"], "blocked")
        started.assert_not_called()

    def test_pending_controller_review_can_start_real_optional_catalogue_reviewer(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "review_pending = True\\n", encoding="utf-8",
        )
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(
            manifest, snapshot, workspace._run,
        )
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": writer_result,
        }
        manifest["commands"]["review"] = list(
            workspace.CONTROLLER_SELF_REVIEW_PENDING_ARGV
        )
        # First-party preflight may have persisted an abandoned batch.
        manifest["first_party_candidate_review_batch"] = "abandoned-preflight-batch"
        workspace._write_manifest(manifest)
        replacement = [
            "claude", "--model", "claude-opus-5-5",
            "--effort", "high", "--permission-mode", "plan",
            "Review the exact bound frozen Candidate; give only real findings.",
        ]
        from grabowski_decision_reviews import _review_route_evidence
        self.assertIsNotNone(_review_route_evidence(replacement))

        def fake_task_start(**kwargs):
            self.assertIn("--review-input-sha256", kwargs["argv"])
            return {"task": {
                "task_id": "authentic-readonly-review-task",
                "host": kwargs["host"], "attempt": 1,
                "resume_policy": "never",
                "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                "cwd": kwargs["cwd"],
            }}
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            # The optional catalogue-route unit test must not depend on the
            # host's real root-owned signer registry. Separate signed E2E
            # fixtures test the actual provenance/verifier independently.
            mock.patch(
                "grabowski_self_review_producer.assert_candidate_review_history",
                return_value=None,
            ) as history_guard,
            mock.patch.object(workspace, "_role_toolchain_preflight", return_value={
                "passed": True,
                "command_sha256": workspace._sha256_json(replacement),
                "environment": {"environment_sha256": "a" * 64},
            }),
            mock.patch.object(
                workspace.tasks, "grabowski_task_start",
                side_effect=fake_task_start,
            ) as started,
        ):
            retried = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "review", replacement,
            )
        history_guard.assert_called_once_with(manifest["workspace_id"])
        self.assertEqual(retried["state"], "retry_started")
        self.assertEqual(retried["attempt"], 1)
        self.assertEqual(
            retried["attempt_record"]["retry_reason"],
            "controller_self_review_optional_role_handoff",
        )
        self.assertEqual(
            retried["attempt_record"]["previous_failure_classification"],
            "controller_self_review_pending",
        )
        self.assertEqual(started.call_count, 1)
        self.assertEqual(
            workspace._manifest(manifest["workspace_id"])["tasks"]["review"],
            "authentic-readonly-review-task",
        )
        # Attempt one retains the authentic replacement-command hash,
        # but consumes no environment-recovery retry allowance.
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertNotIn("first_party_candidate_review_batch", persisted)
        from grabowski_self_review_producer import verify_workspace_candidate_review
        with mock.patch(
            "grabowski_self_review_producer.assert_candidate_review_history",
            return_value=None,
        ) as fallback_history:
            verify_workspace_candidate_review(persisted)
        fallback_history.assert_called_once_with(manifest["workspace_id"])
        retry_state = persisted["role_retries"]["review"]
        self.assertEqual(retry_state["count"], 1)
        self.assertEqual(
            workspace._role_recovery_attempts_used(persisted, "review", retry_state),
            0,
        )
        self.assertEqual(
            workspace._expected_role_argv_sha256(persisted, "review"),
            workspace._sha256_json(replacement),
        )

        # The genuine model route may report an environment failure before
        # producing a semantic verdict. One ordinary recovery retry remains.
        environment_failure = signed_role_receipt(
            "review", persisted, snapshot,
            argv_sha256=workspace._sha256_json(replacement),
            returncode=127, verdict="INVALID",
            failure_classification="environment_toolchain_failure",
        )
        workspace._atomic_json(
            workspace._role_receipt_path(persisted, "review", attempt=1),
            environment_failure,
        )

        def restart_task(**kwargs):
            return {"task": {
                "task_id": "authentic-review-task-2",
                "host": kwargs["host"], "attempt": 1,
                "resume_policy": "never",
                "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                "cwd": kwargs["cwd"],
            }}

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch(
                "grabowski_self_review_producer.assert_candidate_review_history",
                return_value=None,
            ) as recovery_history_guard,
            mock.patch.object(
                workspace, "_task_public",
                return_value={
                    "task_id": "authentic-readonly-review-task",
                    "state": "failed", "terminal": True,
                },
            ),
            mock.patch.object(
                workspace, "_role_toolchain_preflight",
                return_value=passing_toolchain_preflight(
                    persisted, "review", replacement,
                ),
            ),
            mock.patch.object(
                workspace.tasks, "grabowski_task_start",
                side_effect=restart_task,
            ) as restarted,
        ):
            recovered = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "review", replacement,
            )
        recovery_history_guard.assert_called_once_with(manifest["workspace_id"])
        self.assertEqual(recovered["state"], "retry_started")
        self.assertEqual(recovered["attempt"], 2)
        self.assertEqual(restarted.call_count, 1)
        after_recovery = workspace._manifest(manifest["workspace_id"])
        retry_state = after_recovery["role_retries"]["review"]
        self.assertEqual(retry_state["count"], 2)
        self.assertEqual(
            workspace._role_recovery_attempts_used(
                after_recovery, "review", retry_state,
            ),
            1,
        )
        self.assertEqual(
            workspace._expected_role_argv_sha256(after_recovery, "review"),
            workspace._sha256_json(replacement),
        )

    def test_role_retry_blocks_on_review_needs_change(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(manifest, snapshot, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": writer_result,
        }
        manifest["tasks"]["review"] = "review-task-1"
        workspace._write_manifest(manifest)
        receipt = signed_role_receipt(
            "review",
            manifest,
            snapshot,
            verdict="NEEDS_CHANGE",
            findings=[{"summary": "needs a fix"}],
            returncode=1,
        )
        workspace._atomic_json(workspace._role_receipt_path(manifest, "review"), receipt)

        with (
            mock.patch.object(workspace, "_task_public", return_value={"task_id": "review-task-1", "state": "completed", "terminal": True}),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "review", ["python3", "-c", "print('{\"verdict\":\"PASS\",\"findings\":[]}')"]
            )
        self.assertEqual(result["state"], "review_verdict_blocks_retry")
        self.assertEqual(result["verdict"], "NEEDS_CHANGE")
        start.assert_not_called()

    def test_role_retry_blocks_after_close(self) -> None:
        manifest = self.manifest()
        manifest["close_receipt"] = {"state": "complete"}
        workspace._write_manifest(manifest)
        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "workspace_closed")

    def test_role_retry_blocks_on_binding_drift(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        workspace._write_manifest(manifest)
        (self.git.writer / "src" / "app.py").write_text("dirty = True\nextra = 1\n", encoding="utf-8")

        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "binding_drift")

    def test_role_retry_rejects_writer_role(self) -> None:
        manifest = self.manifest()
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "writer may never be retried"):
            workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "writer", ["true"]
            )

    def test_malformed_retry_state_blocks_status_and_retry_fail_closed(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        manifest["tasks"]["tests"] = None
        manifest["role_preflight_blocks"] = {
            "tests": [
                {
                    "failure_classification": "environment_toolchain_failure",
                    "attempt": None,
                    "attempt_consumed": False,
                }
            ]
        }
        manifest["role_retries"] = {
            "tests": {"count": "one", "attempts": []}
        }
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "retry_state_invalid")
        start.assert_not_called()

        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"state": "completed", "terminal": True},
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(workspace._manifest(manifest["workspace_id"]))
        self.assertEqual(
            status["role_retry"]["tests"]["classification"],
            "retry_state_invalid",
        )
        self.assertFalse(status["role_retry"]["tests"]["eligible"])
        self.assertIsNone(status["role_retry"]["tests"]["retries_used"])

    def test_role_retry_enforces_max_one_retry_budget(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        manifest["tasks"]["tests"] = None
        manifest["role_preflight_blocks"] = {"tests": [{"passed": False, "attempt": None, "attempt_consumed": False, "proposed_attempt": 1, "failure_classification": "environment_toolchain_failure"}]}
        manifest["role_retries"] = {"tests": {"count": 1, "attempts": [{"attempt": 2}]}}
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "retry_limit_reached")
        start.assert_not_called()

    def test_close_requires_explicit_abandon_for_failed_roles(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(
            manifest,
            {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
                "tests": {"status": "failed"},
                "review": {"status": "passed", "verdict": "PASS", "findings": []},
            },
        )
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            blocked = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"], snapshot["writer_head"], snapshot["diff_sha256"], collection["result_sha256"]
            )
        self.assertEqual(blocked["state"], "failed_roles_require_explicit_abandonment")
        self.assertEqual(blocked["failed_roles"], ["tests"])
        self.assertTrue(self.git.writer.exists())
        self.assertIsNone(workspace._manifest(manifest["workspace_id"])["close_receipt"])

        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_result", return_value={"returncode": 0, "stdout": "", "stderr": ""}),
            mock.patch.object(
                workspace.resources,
                "release_resources",
                return_value={"released": [{"resource_key": key} for key in manifest["resources"]["lease_keys"]]},
            ),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"],
                snapshot["writer_head"],
                snapshot["diff_sha256"],
                collection["result_sha256"],
                abandon_failed_roles=True,
            )
        receipt = result["close_receipt"]
        self.assertEqual(receipt["closure_outcome"], "abandoned_failed_roles")
        self.assertEqual(receipt["failed_roles"], ["tests"])
        self.assertEqual(receipt["state"], "complete")

    def test_status_reports_role_retry_eligibility_and_recommended_action(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        manifest["role_preflight_blocks"] = {"tests": [{"passed": False, "attempt": None, "attempt_consumed": False, "proposed_attempt": 1, "failure_classification": "environment_toolchain_failure"}]}
        manifest["tasks"]["tests"] = None
        manifest["tasks"]["review"] = None
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        self.assertTrue(status["role_retry"]["tests"]["eligible"])
        self.assertEqual(status["role_retry"]["tests"]["classification"], "eligible")
        self.assertFalse(status["role_retry"]["review"]["eligible"])
        self.assertEqual(status["role_retry"]["review"]["classification"], "not_attempted")
        self.assertEqual(status["recommended_next_action"], "retry_role:tests")

    def test_status_recommends_abandon_for_unretryable_failed_roles(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        persist_collection(
            manifest,
            {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
                "tests": {"status": "failed"},
                "review": {"status": "passed", "verdict": "PASS", "findings": []},
            },
        )
        manifest = workspace._manifest(manifest["workspace_id"])
        receipt = signed_role_receipt("tests", manifest, snapshot, returncode=1)
        workspace._atomic_json(workspace._role_receipt_path(manifest, "tests"), receipt)
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        self.assertEqual(status["failed_roles"], ["tests"])
        self.assertFalse(status["role_retry"]["tests"]["eligible"])
        self.assertEqual(status["role_retry"]["tests"]["classification"], "semantic_test_failure")
        self.assertEqual(status["closure_outcome"], "would_abandon_failed_roles")
        self.assertEqual(status["recommended_next_action"], "close_with_abandon_failed_roles")

    def test_expected_role_command_hash_is_bound_to_selected_attempt(self) -> None:
        manifest = self.manifest()
        original = workspace._sha256_json(manifest["commands"]["tests"])
        second = "2" * 64
        third = "3" * 64
        manifest["role_retries"] = {
            "tests": {
                "count": 2,
                "attempts": [
                    {"attempt": 2, "new_command_sha256": second},
                    {"attempt": 3, "new_command_sha256": third},
                ],
            }
        }
        manifest["role_final_attempt"] = {"tests": 2}
        self.assertEqual(workspace._expected_role_argv_sha256(manifest, "tests"), second)
        self.assertEqual(
            workspace._expected_role_argv_sha256(manifest, "tests", attempt=3), third
        )
        self.assertEqual(
            workspace._expected_role_argv_sha256(manifest, "tests", attempt=1), original
        )
        manifest["role_retries"]["tests"]["attempts"].append(
            {"attempt": 2, "new_command_sha256": "4" * 64}
        )
        self.assertIsNone(workspace._expected_role_argv_sha256(manifest, "tests"))

    def test_role_receipt_paths_are_attempt_specific_and_never_collide(self) -> None:
        manifest = self.manifest()
        first = workspace._role_receipt_path(manifest, "tests", attempt=1)
        second = workspace._role_receipt_path(manifest, "tests", attempt=2)
        self.assertNotEqual(first, second)
        self.assertEqual(first.name, "tests-receipt.json")
        self.assertEqual(second.name, "tests-receipt.attempt-2.json")
        self.assertEqual(workspace._role_final_attempt(manifest, "tests"), 1)
        manifest["role_final_attempt"] = {"tests": 2}
        self.assertEqual(workspace._role_final_attempt(manifest, "tests"), 2)
        with self.assertRaises(workspace.AgentWorkspaceError):
            workspace._role_receipt_path(manifest, "tests", attempt=0)

    def test_status_always_exposes_external_closeout_checklist(self) -> None:
        manifest = self.manifest()
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "running", "terminal": False}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        items = {item["item"] for item in status["external_closeout_checklist"]}
        self.assertEqual(
            items,
            {
                "pr_integration_truth",
                "bureau_task_reconciliation",
                "workspace_lease_release",
                "writer_worktree_archive_or_cleanup",
                "operator_final_summary",
            },
        )

    def test_close_expose_unresolved_external_closeout_checklist(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(manifest, {
            "writer_head": snapshot["writer_head"], "diff_sha256": snapshot["diff_sha256"],
        })
        with (
            mock.patch.object(workspace, "_task_public", return_value={"state": "completed", "terminal": True}),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_result", return_value={"returncode": 0, "stdout": "", "stderr": ""}),
            mock.patch.object(
                workspace.resources,
                "release_resources",
                return_value={"released": [{"resource_key": key} for key in manifest["resources"]["lease_keys"]]},
            ),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"], snapshot["writer_head"], snapshot["diff_sha256"], collection["result_sha256"]
            )
        checklist = result["external_closeout_checklist"]
        self.assertTrue(checklist)
        lease_item = next(item for item in checklist if item["item"] == "workspace_lease_release")
        self.assertEqual(lease_item["status"], "verified")
        self.assertTrue(lease_item["evidence"]["resources_released"])
        checkout_item = next(
            item
            for item in checklist
            if item["item"] == "writer_worktree_archive_or_cleanup"
        )
        self.assertEqual(checkout_item["status"], "verified")
        self.assertEqual(
            checkout_item["evidence"]["selected_action"],
            "register_or_retain",
        )
        self.assertFalse(
            checkout_item["evidence"]["automatic_cleanup_authorized"]
        )
        self.assertTrue(
            all(
                item["status"] == "unknown"
                for item in checklist
                if item["item"]
                not in {
                    "workspace_lease_release",
                    "writer_worktree_archive_or_cleanup",
                }
            )
        )
        bureau_item = next(item for item in checklist if item["item"] == "bureau_task_reconciliation")
        self.assertEqual(bureau_item["binding"], manifest["binding"])


    def test_terminal_typed_environment_failure_retries_as_attempt_two(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": workspace._materialize_writer_patch(manifest, snapshot, workspace._run),
        }
        manifest["tasks"]["tests"] = "tests-task-1"
        workspace._write_manifest(manifest)
        first_receipt = signed_role_receipt(
            "tests",
            manifest,
            snapshot,
            returncode=1,
            failure_classification="environment_toolchain_failure",
        )
        first_path = workspace._role_receipt_path(manifest, "tests", attempt=1)
        workspace._atomic_json(first_path, first_receipt)
        first_bytes = first_path.read_bytes()

        def fake_task_start(**kwargs):
            return {
                "task": {
                    "task_id": "tests-task-2",
                    "host": kwargs["host"],
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._sha256_json(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"task_id": "tests-task-1", "state": "failed", "terminal": True},
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=fake_task_start),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "retry_started")
        self.assertEqual(result["attempt"], 2)
        self.assertEqual(result["attempt_record"]["previous_task_id"], "tests-task-1")
        self.assertEqual(
            result["attempt_record"]["retry_reason"],
            "terminal_environment_toolchain_failure",
        )
        self.assertEqual(
            result["attempt_record"]["previous_failure_classification"],
            "environment_toolchain_failure",
        )
        self.assertEqual(result["attempt_record"]["selected_final_attempt"], 2)
        self.assertEqual(
            result["attempt_record"]["previous_receipt_sha256"],
            first_receipt["receipt_sha256"],
        )
        self.assertEqual(first_path.read_bytes(), first_bytes)
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(persisted["role_final_attempt"]["tests"], 2)
        self.assertEqual(persisted["tasks"]["tests"], "tests-task-2")
        self.assertFalse(workspace._role_receipt_path(manifest, "tests", attempt=2).exists())

    def test_explicit_semantic_rc127_does_not_become_environment_retry(self) -> None:
        manifest = self.manifest()
        manifest["commands"]["tests"] = ["missing-tool"]
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        manifest["tasks"]["tests"] = "tests-task-1"
        workspace._write_manifest(manifest)
        receipt = signed_role_receipt(
            "tests",
            manifest,
            snapshot,
            returncode=127,
            failure_classification="semantic_test_failure",
            stderr_tail="bwrap: execvp missing-tool: No such file or directory",
        )
        workspace._atomic_json(workspace._role_receipt_path(manifest, "tests"), receipt)
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"task_id": "tests-task-1", "state": "failed", "terminal": True},
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "semantic_test_failure")
        start.assert_not_called()

    def test_toolchain_probe_source_does_not_execute_sitecustomize_or_target_module(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site_marker = root / "sitecustomize-ran"
            module_marker = root / "module-ran"
            (root / "sitecustomize.py").write_text(
                f"from pathlib import Path\nPath({str(site_marker)!r}).write_text('ran')\n",
                encoding="utf-8",
            )
            (root / "probe_target.py").write_text(
                f"from pathlib import Path\nPath({str(module_marker)!r}).write_text('ran')\n",
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    role._MODULE_PROBE_SOURCE,
                    "probe_target",
                    sys.executable,
                ],
                cwd=root,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertTrue(json.loads(completed.stdout)["module_found"])
        self.assertFalse(site_marker.exists())
        self.assertFalse(module_marker.exists())

    def test_toolchain_probe_uses_exact_resolved_interpreter_without_site_initialization(self) -> None:
        manifest = self.manifest()
        resolved = "/custom/venv/bin/python3"

        def capture(payload: bytes) -> sandbox.BoundedCapture:
            return sandbox.BoundedCapture(
                returncode=0,
                stdout_bytes=len(payload),
                stderr_bytes=0,
                stdout_sha256="a" * 64,
                stderr_sha256="b" * 64,
                stdout_tail=payload.decode("utf-8"),
                stderr_tail="",
                stdout_content=payload,
                stdout_content_exceeded=False,
                stdout_limit_exceeded=False,
                stderr_limit_exceeded=False,
            )

        captures = [
            capture(
                json.dumps(
                    {
                        "executable_found": True,
                        "resolved_executable": resolved,
                    }
                ).encode("utf-8")
            ),
            capture(b'{"module_found": true}'),
        ]
        with (
            mock.patch.object(role, "runtime_sandbox_argv", side_effect=lambda argv: argv),
            mock.patch.object(
                role,
                "run_bounded_capture",
                side_effect=captures,
            ) as run_capture,
        ):
            result = self.real_role_toolchain_preflight(
                manifest, "tests", ["python3", "-m", "unittest"]
            )
        self.assertTrue(result["passed"])
        self.assertEqual(result["resolved_executable"], resolved)
        self.assertEqual(run_capture.call_count, 2)
        executable_probe = run_capture.call_args_list[0].args[0]
        module_probe = run_capture.call_args_list[1].args[0]
        executable_index = executable_probe.index(role._sandbox_probe_python())
        self.assertEqual(
            executable_probe[executable_index + 1 : executable_index + 4],
            ["-I", "-S", "-c"],
        )
        module_index = module_probe.index(resolved)
        self.assertEqual(
            module_probe[module_index + 1 : module_index + 4],
            ["-I", "-S", "-c"],
        )
        self.assertEqual(module_probe[-2:], ["unittest", resolved])


    def test_preflight_probe_error_is_not_reported_as_missing_prerequisites(self) -> None:
        manifest = self.manifest()
        with (
            mock.patch.object(role, "runtime_sandbox_argv", side_effect=lambda argv: argv),
            mock.patch.object(role, "run_bounded_capture", side_effect=OSError("probe unavailable")),
        ):
            result = self.real_role_toolchain_preflight(
                manifest, "tests", ["python3", "-m", "unittest"]
            )
        self.assertFalse(result["passed"])
        self.assertEqual(result["failure_classification"], "toolchain_probe_error")
        self.assertFalse(result["missing_executable"])
        self.assertFalse(result["missing_python_module"])
        self.assertIn("probe unavailable", result["probe_error"])

    def test_preflight_checks_exact_executable_path(self) -> None:
        manifest = self.manifest()
        capture = sandbox.BoundedCapture(
            returncode=0,
            stdout_bytes=52,
            stderr_bytes=0,
            stdout_sha256="a" * 64,
            stderr_sha256="b" * 64,
            stdout_tail='{"executable_found": false, "resolved_executable": null}',
            stderr_tail="",
            stdout_content=b'{"executable_found": false, "resolved_executable": null}',
            stdout_content_exceeded=False,
            stdout_limit_exceeded=False,
            stderr_limit_exceeded=False,
        )
        with (
            mock.patch.object(role, "runtime_sandbox_argv", side_effect=lambda argv: argv),
            mock.patch.object(role, "run_bounded_capture", return_value=capture),
        ):
            result = self.real_role_toolchain_preflight(
                manifest, "tests", ["/definitely/missing/python3", "-m", "unittest"]
            )
        self.assertEqual(result["executable"], "/definitely/missing/python3")
        self.assertTrue(result["missing_executable"])
        self.assertFalse(result["missing_python_module"])
        self.assertEqual(result["failure_classification"], "environment_toolchain_failure")

    def test_close_blocks_complete_collection_with_incomplete_role_evidence(self) -> None:
        manifest = self.manifest()
        self.git.commit_writer()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        collection = persist_collection(
            manifest,
            {"writer_head": snapshot["writer_head"], "diff_sha256": snapshot["diff_sha256"]},
        )
        collection.pop("review")
        collection["result_sha256"] = workspace._collection_result_sha256(collection)
        manifest["collection"] = collection
        workspace._write_manifest(manifest)
        workspace._atomic_json(
            self.state / manifest["workspace_id"] / "collection-receipt.json", collection
        )
        with (
            mock.patch.object(
                workspace, "_task_public", return_value={"state": "completed", "terminal": True}
            ),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_close(
                manifest["workspace_id"],
                snapshot["writer_head"],
                snapshot["diff_sha256"],
                collection["result_sha256"],
            )
        self.assertEqual(result["state"], "incomplete_role_evidence")
        self.assertEqual(result["incomplete_roles"], ["review"])
        self.assertIsNone(workspace._manifest(manifest["workspace_id"])["close_receipt"])



    def test_review_environment_failure_precedes_invalid_output_classification(self) -> None:
        payload = {"returncode": 126, "verdict": "INVALID", "error": "invalid review"}
        with mock.patch.object(
            role,
            "toolchain_probe",
            return_value={"failure_classification": "environment_toolchain_failure"},
        ):
            classification = role.classify_result(
                "review", ["python3", "-m", "missing_reviewer"], self.git.writer, payload
            )
        self.assertEqual(classification, "environment_toolchain_failure")
        self.assertEqual(
            payload["post_failure_toolchain_probe"]["failure_classification"],
            "environment_toolchain_failure",
        )

    def test_role_attempt_receipt_create_only_preserves_existing_bytes(self) -> None:
        target = self.root / "immutable-attempt.json"
        target.write_text("original\n", encoding="utf-8")
        target.chmod(0o600)
        before = target.read_bytes()
        with self.assertRaisesRegex(FileExistsError, "already exists"):
            role.write_receipt(target, {"schema_version": 1}, create_only=True)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(list(target.parent.glob(f".{target.name}.*.tmp")), [])

    def test_role_attempt_receipt_create_only_publish_race_preserves_winner(self) -> None:
        target = self.root / "raced-attempt.json"
        winner = b'{"winner": true}\n'

        def competing_publish(*args: object, **kwargs: object) -> None:
            del args, kwargs
            target.write_bytes(winner)
            target.chmod(0o600)
            raise FileExistsError("competing publisher won")

        with mock.patch.object(role.os, "link", side_effect=competing_publish):
            with self.assertRaisesRegex(FileExistsError, "already exists"):
                role.write_receipt(
                    target,
                    {"schema_version": 1, "winner": False},
                    create_only=True,
                )
        self.assertEqual(target.read_bytes(), winner)
        self.assertEqual(list(target.parent.glob(f".{target.name}.*.tmp")), [])

    def test_role_attempt_receipt_rejects_broken_symlink_target(self) -> None:
        target = self.root / "broken-attempt.json"
        target.symlink_to(self.root / "missing-receipt.json")
        with self.assertRaisesRegex(PermissionError, "owner-controlled regular file"):
            role.write_receipt(target, {"schema_version": 1}, create_only=True)
        self.assertTrue(target.is_symlink())
        self.assertEqual(list(target.parent.glob(f".{target.name}.*.tmp")), [])



    def test_untyped_legacy_missing_executable_text_does_not_authorize_retry(self) -> None:
        manifest = self.manifest()
        manifest["commands"]["tests"] = ["missing-tool"]
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
        }
        manifest["tasks"]["tests"] = "legacy-tests-task"
        workspace._write_manifest(manifest)
        receipt = signed_role_receipt(
            "tests",
            manifest,
            snapshot,
            returncode=127,
            stderr_tail="bwrap: execvp missing-tool: No such file or directory",
        )
        workspace._atomic_json(workspace._role_receipt_path(manifest, "tests"), receipt)
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"task_id": "legacy-tests-task", "state": "failed", "terminal": True},
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_role_retry(
                manifest["workspace_id"], "tests", ["python3", "-m", "unittest"]
            )
        self.assertEqual(result["state"], "semantic_test_failure")
        start.assert_not_called()

    def test_private_runtime_venv_falls_back_to_usr_interpreter(self) -> None:
        calls: list[list[str]] = []

        def probe(repo: Path, command: list[str]):
            del repo
            calls.append(command)
            if len(calls) == 1:
                return ({"executable_found": True, "resolved_executable": "/usr/bin/python3"}, None, 0)
            return ({"module_found": True}, None, 0)

        with (
            mock.patch.object(role.sys, "executable", "/home/alex/private-venv/bin/python"),
            mock.patch.object(role, "_probe_json", side_effect=probe),
        ):
            result = role.toolchain_probe(
                Path("/tmp/repository"),
                ["/usr/bin/python3", "-m", "unittest"],
            )

        self.assertTrue(result["passed"])
        self.assertEqual(calls[0][0], str(Path("/usr/bin/python3").resolve(strict=True)))
        self.assertEqual(calls[1][0], "/usr/bin/python3")

    def test_probe_runner_returns_resolved_usr_path_for_private_symlink(self) -> None:
        resolved = Path("/usr/bin/python3.10")
        with (
            mock.patch.object(role.sys, "executable", "/home/alex/private-venv/bin/python"),
            mock.patch.object(Path, "resolve", return_value=resolved),
            mock.patch.object(Path, "is_file", return_value=True),
            mock.patch.object(role.os, "access", return_value=True),
        ):
            self.assertEqual(role._sandbox_probe_python(), str(resolved))

    def test_probe_runner_fails_closed_without_usr_python(self) -> None:
        with (
            mock.patch.object(role.sys, "executable", "/home/alex/private-venv/bin/python"),
            mock.patch.object(Path, "resolve", side_effect=FileNotFoundError("missing")),
        ):
            with self.assertRaisesRegex(RuntimeError, "no Python interpreter"):
                role._sandbox_probe_python()

    def test_forged_close_outcome_is_not_projected_without_valid_receipt(self) -> None:
        manifest = self.manifest()
        manifest["close_receipt"] = {"closure_outcome": "successful"}
        workspace._write_manifest(manifest)
        self.assertEqual(workspace._prospective_closure_outcome(manifest, None), "unknown")




    def persist_complete_close_receipt(self, manifest: dict) -> dict:
        receipt = signed_receipt(
            {
                "schema_version": 1,
                "state": "complete",
                "workspace_id": manifest["workspace_id"],
                "resources_released": True,
                "remaining_resource_keys": [],
                "closure_outcome": "successful",
            }
        )
        manifest["close_receipt"] = receipt
        workspace._atomic_json(
            workspace._workspace_dir(manifest["workspace_id"]) / "close-receipt.json",
            receipt,
        )
        return receipt

    def test_complete_workspace_close_outcome_binds_governor_once(self) -> None:
        manifest = self.manifest()
        self.persist_complete_close_receipt(manifest)
        manifest["route_evidence"] = workspace._normalize_route_evidence(
            complete_route_evidence()
        )
        same = "1" * 64
        changed = "2" * 64
        manifest["role_retries"] = {
            "tests": {
                "count": 1,
                "attempts": [
                    {
                        "old_command_sha256": same,
                        "new_command_sha256": same,
                    }
                ],
            },
            "review": {
                "count": 1,
                "attempts": [
                    {
                        "old_command_sha256": same,
                        "new_command_sha256": changed,
                    }
                ],
            },
        }
        outcome = {
            "schema_version": 3,
            "workspace_id": manifest["workspace_id"],
            "phase": "close",
            "route_evidence": manifest["route_evidence"],
            "route_legacy_compatibility": False,
            "evidence_complete": True,
            "missing_fields": [],
            "retry_measurement": {"total": 2, "unchanged": 1, "changed": 1},
            "first_pass_role_results": {
                "writer": {"state": "completed", "receipt_sha256": "d" * 64},
                "tests": {"status": "passed", "returncode": 0, "receipt_sha256": "e" * 64},
                "review": {
                    "status": "passed",
                    "returncode": 0,
                    "verdict": "PASS",
                    "receipt_sha256": "f" * 64,
                },
            },
            "elapsed_seconds": 600,
            "tool_calls": {
                "known_mutating_call_count": 5,
                "counting_basis": "integrity_valid_workspace_event_log",
                "event_log_integrity_bound": True,
            },
        }
        outcome["outcome_sha256"] = workspace._sha256_json(outcome)
        first = workspace._bind_workspace_execution_outcome(manifest, outcome)
        second = workspace._bind_workspace_execution_outcome(manifest, outcome)
        self.assertEqual(first, second)
        self.assertEqual(first["state"], "recorded")
        self.assertEqual(first["mapped_outcome"]["unchanged_retries"], 1)
        self.assertEqual(
            first["measurement_basis"]["changed_retries_excluded"], 1
        )
        self.assertEqual(first["mapped_outcome"]["ambiguous_mutation_outcomes"], 0)
        self.assertEqual(first["mapped_outcome"]["actual_route"], "workspace_with_contrast")
        self.assertEqual(
            len(friction.EXECUTION_OUTCOME_LOG.read_text(encoding="utf-8").splitlines()),
            1,
        )
        reference = manifest["execution_outcome_bindings"]["close"]
        self.assertEqual(reference["binding_id"], first["binding_id"])
        self.assertTrue(Path(reference["path"]).is_file())

    def test_workspace_closed_event_readback_recovers_manifest_sequence(self) -> None:
        manifest = self.manifest()
        close_receipt = self.persist_complete_close_receipt(manifest)
        binding = {"state": "recorded", "binding_id": "b" * 64}
        workspace._ensure_workspace_closed_event(manifest, close_receipt, binding)
        observed_sequence = manifest["event_sequence"]
        manifest["event_sequence"] = observed_sequence - 1

        workspace._ensure_workspace_closed_event(manifest, close_receipt, binding)

        self.assertEqual(manifest["event_sequence"], observed_sequence)
        counts, integrity_bound = workspace._workspace_event_type_counts(manifest)
        self.assertTrue(integrity_bound)
        self.assertEqual(counts["workspace_closed"], 1)

    def test_workspace_outcome_binding_fails_closed_on_incomplete_evidence(self) -> None:
        manifest = self.manifest()
        self.persist_complete_close_receipt(manifest)
        manifest["route_evidence"] = workspace._normalize_route_evidence(
            complete_route_evidence()
        )
        outcome = {
            "schema_version": 3,
            "workspace_id": manifest["workspace_id"],
            "phase": "close",
            "route_evidence": manifest["route_evidence"],
            "route_legacy_compatibility": False,
            "evidence_complete": False,
            "missing_fields": ["elapsed_seconds"],
            "retry_measurement": {"total": 0, "unchanged": 0, "changed": 0},
        }
        outcome["outcome_sha256"] = workspace._sha256_json(outcome)
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceActionError, "elapsed_seconds"
        ):
            workspace._bind_workspace_execution_outcome(manifest, outcome)
        self.assertFalse(friction.EXECUTION_OUTCOME_LOG.exists())

    def test_legacy_workspace_outcome_is_explicitly_not_bound(self) -> None:
        manifest = self.manifest()
        self.persist_complete_close_receipt(manifest)
        route, _complete, _legacy = workspace._route_gate(manifest)
        outcome = {
            "schema_version": 3,
            "workspace_id": manifest["workspace_id"],
            "phase": "close",
            "route_evidence": route,
            "route_legacy_compatibility": True,
            "evidence_complete": True,
        }
        outcome["outcome_sha256"] = workspace._sha256_json(outcome)
        result = workspace._bind_workspace_execution_outcome(manifest, outcome)
        self.assertEqual(result["state"], "not_applicable_legacy_route")
        self.assertFalse(result["recorded"])
        self.assertFalse(friction.EXECUTION_OUTCOME_LOG.exists())

    def test_workspace_outcome_receipt_is_phase_bound_and_idempotent(self) -> None:
        manifest = self.manifest()
        collection = persist_collection(
            manifest,
            {
                "workspace_id": manifest["workspace_id"],
                "binding": manifest["binding"],
                "expected_base_head": manifest["expected_base_head"],
                "writer_head": manifest["expected_base_head"],
                "diff_sha256": "d" * 64,
                "writer_result": {
                    "type": "patch",
                    "path": str(self.state / manifest["workspace_id"] / "writer.patch"),
                    "sha256": "e" * 64,
                    "bytes": 10,
                    "applies_to": manifest["expected_base_head"],
                },
                "changed_paths": ["src/app.py"],
                "scope_passed": True,
                "scope_violations": [],
                "dirty": True,
                "base_drift": False,
                "integration_probe": None,
                "task_ids": {"writer": "writer-task", "tests": "tests-task", "review": "review-task"},
                "writer_task": {"state": "completed"},
                "writer_receipt_sha256": "f" * 64,
                "collected_at": "2026-07-13T05:30:00+00:00",
            },
        )
        manifest["collection"] = collection
        manifest["created_at"] = "2026-07-13T05:20:00+00:00"
        first = workspace._publish_workspace_outcome(manifest, "collection")
        second = workspace._publish_workspace_outcome(manifest, "collection")
        self.assertEqual(first, second)
        self.assertEqual(first["phase"], "collection")
        self.assertEqual(first["elapsed_seconds"], 600)
        self.assertEqual(first["route_evidence"]["actual_route"], "full_workspace")
        self.assertFalse(first["route_evidence"]["evidence_complete"])
        self.assertEqual(
            first["frozen_result_identity"]["result_sha256"],
            collection["result_sha256"],
        )
        self.assertTrue(workspace._outcome_receipt_path(manifest, "collection").is_file())
        self.assertEqual(
            manifest["outcome_receipts"]["collection"]["outcome_sha256"],
            first["outcome_sha256"],
        )
        self.assertFalse(first["evidence_complete"])
        self.assertTrue(first["route_legacy_compatibility"])
        self.assertNotIn("route_evidence", first["missing_fields"])
        self.assertIn(
            "first_pass_role_results.tests.receipt_sha256",
            first["missing_fields"],
        )

    def test_workspace_outcome_with_route_and_role_receipts_is_complete_and_versioned(self) -> None:
        manifest = self.manifest()
        manifest["route_evidence"] = workspace._normalize_route_evidence(complete_route_evidence())
        manifest["created_at"] = "2026-07-13T05:20:00+00:00"
        for role_name in ("tests", "review"):
            payload = {"role": role_name, "returncode": 0}
            if role_name == "review":
                payload.update({"verdict": "PASS", "findings": []})
            workspace._atomic_json(
                workspace._role_receipt_path(manifest, role_name, attempt=1),
                signed_receipt(payload),
            )
        base = {
            "workspace_id": manifest["workspace_id"],
            "binding": manifest["binding"],
            "expected_base_head": manifest["expected_base_head"],
            "writer_head": manifest["expected_base_head"],
            "diff_sha256": "d" * 64,
            "writer_result": {
                "type": "patch",
                "path": str(self.state / manifest["workspace_id"] / "writer.patch"),
                "sha256": "e" * 64,
                "bytes": 10,
                "applies_to": manifest["expected_base_head"],
            },
            "writer_task": {"state": "completed"},
            "writer_receipt_sha256": "f" * 64,
            "collected_at": "2026-07-13T05:30:00+00:00",
        }
        first_collection = persist_collection(manifest, base)
        manifest["collection"] = first_collection
        workspace._append_workspace_event(manifest, "plan_created", outcome="planned")
        workspace._append_workspace_event(manifest, "collection_requested", outcome="observing")
        workspace._append_workspace_event(manifest, "collection_requested", outcome="observing")
        first = workspace._publish_workspace_outcome(manifest, "collection")
        self.assertTrue(first["tool_calls"]["event_log_integrity_bound"])
        self.assertEqual(first["tool_calls"]["known_mutating_calls"]["collect"], 2)
        self.assertTrue(first["evidence_complete"])
        self.assertEqual(first["missing_fields"], [])
        self.assertEqual(first["route_evidence"]["status"], "verified")
        first_path = workspace._outcome_receipt_path(manifest, "collection")
        updated = dict(base)
        updated["collected_at"] = "2026-07-13T05:31:00+00:00"
        updated["tests"] = {"status": "passed", "returncode": 0, "receipt_sha256": "1" * 64}
        second_collection = persist_collection(manifest, updated)
        manifest["collection"] = second_collection
        second = workspace._publish_workspace_outcome(manifest, "collection")
        second_path = workspace._outcome_receipt_path(manifest, "collection")
        self.assertNotEqual(first["outcome_identity"], second["outcome_identity"])
        self.assertNotEqual(first_path, second_path)
        self.assertTrue(first_path.is_file())
        self.assertTrue(second_path.is_file())
        self.assertEqual(len(manifest["outcome_receipts"]["collection"]["history"]), 2)


    def test_native_nix_store_virtualenv_needs_no_second_sandbox_mount(self) -> None:
        # A native Nix package already lives under the sandbox's immutable
        # /nix/store bind. Rebinding it as a generic venv adds a forbidden
        # /nix directory even though no additional access is necessary.
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary) / "repo"
            repo.mkdir()
            package = Path("/nix/store/" + "a" * 32 + "-grabowski-operator-test")
            with (
                mock.patch.object(Path, "resolve", autospec=True,
                                  side_effect=lambda path, strict=False: path),
                mock.patch.object(Path, "is_file", autospec=True,
                                  side_effect=lambda path: path == package / "pyvenv.cfg"),
            ):
                bindings, directories = role._declared_virtualenv_binding(
                    repo, [str(package / "bin/python3"), "-m", "grabowski_self_review_producer"]
                )
        self.assertEqual(bindings, [])
        self.assertEqual(directories, [])


    def test_declared_external_virtualenv_is_bound_read_only_without_home_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo = base / "repo"
            repo.mkdir()
            environment = base / "toolchain" / ".venv"
            executable = environment / "bin" / "python"
            executable.parent.mkdir(parents=True)
            executable.write_text("#!/bin/sh\n", encoding="utf-8")
            executable.chmod(0o755)
            (environment / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            bindings, directories = role._declared_virtualenv_binding(repo, [str(executable), "-m", "unittest"])
        self.assertEqual(bindings, [(environment.resolve(), environment.resolve())])
        self.assertIn(environment.parent.resolve(), directories)
        self.assertNotIn(Path.home(), [source for source, _target in bindings])

    def test_workspace_local_virtualenv_needs_no_extra_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary) / "repo"
            executable = repo / ".venv" / "bin" / "python"
            executable.parent.mkdir(parents=True)
            executable.write_text("#!/bin/sh\n", encoding="utf-8")
            executable.chmod(0o755)
            (repo / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            bindings, directories = role._declared_virtualenv_binding(repo, [str(executable)])
        self.assertEqual(bindings, [])
        self.assertEqual(directories, [])

    def test_terminal_writer_failure_has_explicit_salvage_action(self) -> None:
        action = workspace._recommended_next_action(
            creation_ready=True,
            closed=False,
            route_gate_passed=True,
            closeable=False,
            success_ready=False,
            role_retry={},
            failed_roles=["writer"],
            incomplete_roles=[],
            writer_terminal_failure=True,
        )
        self.assertEqual(action, "salvage_or_close_failed_writer")


    def test_empty_review_findings_object_normalizes_to_empty_list(self) -> None:
        verdict, findings, error, normalized = role._normalize_review_object(
            {"verdict": "PASS", "findings": {}}
        )
        self.assertEqual(verdict, "PASS")
        self.assertEqual(findings, [])
        self.assertIsNone(error)
        self.assertTrue(normalized)

    def test_nonempty_review_findings_object_remains_invalid(self) -> None:
        verdict, findings, error, normalized = role._normalize_review_object(
            {"verdict": "PASS", "findings": {"summary": "hidden shape"}}
        )
        self.assertIsNone(verdict)
        self.assertIsNone(findings)
        self.assertIn("list of objects", str(error))
        self.assertFalse(normalized)

    def test_unchanged_failed_preflight_is_reused(self) -> None:
        command = ["/missing/python", "-m", "pytest"]
        failed = {
            "passed": False,
            "command_sha256": workspace._sha256_json(command),
            "failure_classification": "toolchain_probe_error",
        }
        manifest = {"role_preflight_blocks": {"tests": [failed]}}
        self.assertEqual(
            workspace._cached_role_preflight_block(manifest, "tests", command),
            failed,
        )

    def test_changed_preflight_command_is_not_reused(self) -> None:
        failed_command = ["/missing/python", "-m", "pytest"]
        manifest = {
            "role_preflight_blocks": {
                "tests": [{
                    "passed": False,
                    "command_sha256": workspace._sha256_json(failed_command),
                    "failure_classification": "toolchain_probe_error",
                }]
            }
        }
        self.assertIsNone(
            workspace._cached_role_preflight_block(
                manifest, "tests", ["/usr/bin/python3", "-m", "unittest"]
            )
        )


    def _closed_cleanup_manifest(self) -> dict:
        manifest = self.manifest()
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        receipt = signed_receipt(
            {
                "schema_version": 1,
                "state": "complete",
                "workspace_id": manifest["workspace_id"],
                "expected_head": self.git.base,
                "expected_diff_sha256": "d" * 64,
                "expected_result_sha256": "e" * 64,
                "closed_at": "2026-01-01T00:00:00+00:00",
                "task_states": {
                    "writer": {"task_id": "writer-task", "state": "completed", "terminal": True},
                    "tests": {"task_id": None, "state": "not_started", "terminal": False},
                    "review": {"task_id": None, "state": "not_started", "terminal": False},
                },
                "cancelled_roles": [],
                "writer_worktree": manifest["writer_worktree"],
                "writer_branch": manifest["writer_branch"],
                "worktree_preserved": True,
                "branch_preserved": True,
                "dirty": False,
                "tmux_removed": False,
                "resources_released": True,
                "released_resource_keys": manifest["resources"]["lease_keys"],
                "remaining_resource_keys": [],
                "resource_release_error": None,
                "no_unsecured_changes_discarded": True,
                "failed_roles": [],
                "abandon_failed_roles": False,
                "closure_outcome": "successful",
            }
        )
        manifest["close_receipt"] = receipt
        workspace._atomic_json(
            self.state / manifest["workspace_id"] / "close-receipt.json",
            receipt,
        )
        workspace._write_manifest(manifest)
        return manifest

    def test_record_workspace_lifecycle_effect_requires_durable_readback(self) -> None:
        manifest = self._closed_cleanup_manifest()
        intent_id = "lifecycle-durable-intent"
        reference = {
            "execution_id": "workspace:archive:durable",
            "status": "succeeded",
            "receipt_sha256": "a" * 64,
        }
        manifest["workspace_cleanup_intent"] = {
            "intent_id": intent_id,
            "lifecycle_effects": {},
        }
        workspace._write_manifest(manifest)

        recorded = workspace._record_workspace_lifecycle_effect(
            manifest,
            intent_id=intent_id,
            effect_kind="workspace_archive",
            reference=reference,
        )

        self.assertEqual(recorded, reference)
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(
            persisted["workspace_cleanup_intent"]["lifecycle_effects"][
                "workspace_archive"
            ],
            reference,
        )

    def test_record_workspace_lifecycle_effect_fails_closed_on_stale_readback(self) -> None:
        manifest = self._closed_cleanup_manifest()
        intent_id = "lifecycle-stale-readback-intent"
        reference = {
            "execution_id": "workspace:archive:stale",
            "status": "succeeded",
            "receipt_sha256": "b" * 64,
        }
        manifest["workspace_cleanup_intent"] = {
            "intent_id": intent_id,
            "lifecycle_effects": {},
        }
        workspace._write_manifest(manifest)
        stale = dict(manifest)
        stale["workspace_cleanup_intent"] = {
            "intent_id": intent_id,
            "lifecycle_effects": {},
        }

        with mock.patch.object(workspace, "_manifest", return_value=stale):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError,
                "was not durably persisted",
            ):
                workspace._record_workspace_lifecycle_effect(
                    manifest,
                    intent_id=intent_id,
                    effect_kind="workspace_archive",
                    reference=reference,
                )

    def _mature_checkout_archive(self, archive_id: str) -> None:
        archive = workspace.checkouts._load_archive(archive_id)
        mature_at = (
            int(time.time())
            - workspace.checkouts.CHECKOUT_CLEANUP_GRACE_SECONDS
            - 1
        )
        with workspace.checkouts._database() as connection:
            connection.execute(
                "UPDATE archives SET created_at_unix=?, retention_until_unix=? "
                "WHERE archive_id=?",
                (mature_at, mature_at, archive_id),
            )
            connection.execute(
                "UPDATE retention SET retention_until_unix=? WHERE checkout_key=?",
                (mature_at, archive["checkout_key"]),
            )
            connection.execute(
                "UPDATE lifecycle_bindings SET retention_until_unix=? "
                "WHERE checkout_key=?",
                (mature_at, archive["checkout_key"]),
            )
            connection.commit()
        # Checkout cleanup requires the archived head on local remote-tracking
        # refs. Success-path fixtures must publish that evidence after grace.
        head = archive.get("head")
        branch = archive.get("branch") or "feat/writer"
        if isinstance(head, str) and head and isinstance(branch, str) and branch:
            self.git.publish_remote_head(head, branch)

    def test_unknown_role_outcome_requires_reconcile_before_retry(self) -> None:
        manifest = self.manifest()
        manifest["tasks"]["tests"] = "tests-task"
        frozen = {"writer_head": self.git.base, "diff_sha256": "a" * 64, "dirty": False}
        for unknown_state in ("outcome_unknown", "observation_error", "interrupted"):
            with self.subTest(state=unknown_state):
                with mock.patch.object(
                    workspace,
                    "_task_public",
                    return_value={
                        "task_id": "tests-task",
                        "state": unknown_state,
                        "terminal": False,
                        "reconcile_required": True,
                    },
                ) as task_status:
                    classification, detail = workspace._role_retry_classification(
                        manifest, "tests", frozen, read_only=True
                    )
                self.assertEqual("unknown_prior_outcome", classification)
                self.assertTrue(detail["reconcile_required"])
                task_status.assert_called_once_with("tests-task", read_only=True)

    def test_unknown_role_outcome_has_reconcile_next_action(self) -> None:
        selected = workspace._recommended_next_action(
            creation_ready=True,
            closed=False,
            route_gate_passed=True,
            closeable=False,
            success_ready=False,
            role_retry={
                "tests": {
                    "classification": "unknown_prior_outcome",
                    "eligible": False,
                    "reconcile_required": True,
                }
            },
            failed_roles=[],
            incomplete_roles=[],
        )
        self.assertEqual("reconcile_role_task_outcome", selected)

    def test_collect_quickly_completed_tests_refreshes_and_starts_review(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        manifest["tasks"]["tests"] = "tests-task"
        workspace._write_manifest(manifest)
        refreshed = False
        calls = []
        started = []

        def role_status(task_id: str, *, read_only: bool = False) -> dict:
            nonlocal refreshed
            calls.append((task_id, read_only))
            if task_id == "writer-task":
                return {"task_id": task_id, "state": "completed", "terminal": True}
            if task_id == "tests-task":
                if not read_only:
                    refreshed = True
                    return {"task_id": task_id, "state": "completed", "terminal": True}
                return {
                    "task_id": task_id, "state": "completed", "terminal": True,
                    "persisted_state": "completed" if refreshed else "running",
                    "observation_mode": "unpersisted_readonly_probe",
                    "reconcile_required": not refreshed,
                }
            if task_id == "review-task":
                return {"task_id": task_id, "state": "running", "terminal": False}
            raise AssertionError(f"unexpected task {task_id}")

        def role_start(_manifest: dict, role: str, _snapshot: dict) -> dict:
            started.append(role)
            return {"task_id": "review-task"}

        with (
            mock.patch.object(workspace, "_task_public", side_effect=role_status),
            mock.patch.object(workspace, "_start_role_task", side_effect=role_start),
            mock.patch.object(
                workspace, "_role_toolchain_preflight",
                side_effect=passing_toolchain_preflight,
            ),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            first = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
            second = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("collecting", first["state"])
        self.assertEqual(["review"], first["started_roles"])
        self.assertEqual("collecting", second["state"])
        self.assertEqual(["review"], started)
        self.assertTrue(refreshed)
        self.assertIn(("tests-task", False), calls)
        self.assertIn(("tests-task", True), calls)
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual("review-task", persisted["tasks"]["review"])
        self.assertEqual({}, persisted["task_start_intents"])

    def test_collect_failed_terminal_refresh_still_blocks_review(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        manifest["tasks"]["tests"] = "tests-task"
        workspace._write_manifest(manifest)
        attempts = []

        def role_status(task_id: str, *, read_only: bool = False) -> dict:
            if task_id == "writer-task":
                return {"task_id": task_id, "state": "completed", "terminal": True}
            if task_id != "tests-task":
                raise AssertionError("unexpected task")
            attempts.append(read_only)
            if not read_only:
                return {
                    "task_id": task_id, "state": "observation_error",
                    "terminal": False, "reconcile_required": True,
                }
            return {
                "task_id": task_id, "state": "completed", "terminal": True,
                "persisted_state": "running",
                "observation_mode": "unpersisted_readonly_probe",
                "reconcile_required": True,
            }

        with (
            mock.patch.object(workspace, "_task_public", side_effect=role_status),
            mock.patch.object(workspace, "_start_role_task") as start,
            mock.patch.object(workspace, "_role_toolchain_preflight") as preflight,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("role_outcome_unknown", result["state"])
        self.assertEqual(["tests"], result["reconcile_roles"])
        self.assertIn(False, attempts)
        start.assert_not_called()
        preflight.assert_not_called()

    def test_collect_existing_uncertain_role_blocks_missing_sibling(self) -> None:
        cases = (
            ("tests", "outcome_unknown", False),
            ("tests", "observation_error", False),
            ("tests", "interrupted", False),
            ("tests", "unknown", False),
            ("tests", "running", True),
            ("review", "outcome_unknown", False),
            ("review", "observation_error", False),
            ("review", "interrupted", False),
            ("review", "unknown", False),
            ("review", "running", True),
        )
        for existing, state, reconciliation in cases:
            with self.subTest(existing=existing, state=state, reconciliation=reconciliation):
                manifest = self.manifest()
                (self.git.writer / "src" / "app.py").write_text(
                    "dirty = True\n", encoding="utf-8"
                )
                task_id = f"{existing}-task"
                missing = "review" if existing == "tests" else "tests"
                manifest["tasks"][existing] = task_id
                workspace._write_manifest(manifest)
                readonly_calls = []

                def task_state(current: str, *, read_only: bool = False) -> dict:
                    if current == "writer-task":
                        return {"task_id": current, "state": "completed", "terminal": True}
                    if current == task_id:
                        readonly_calls.append(read_only)
                        return {"task_id": current, "state": state, "terminal": False,
                                "reconcile_required": reconciliation}
                    return {"task_id": current, "state": "running", "terminal": False}

                with (
                    mock.patch.object(workspace, "_task_public", side_effect=task_state),
                    mock.patch.object(
                        workspace, "_start_role_task",
                        return_value={"task_id": f"{missing}-task"},
                    ) as start,
                    mock.patch.object(workspace.operator, "_require_operator_mutation"),
                    mock.patch.object(
                        workspace, "_role_toolchain_preflight",
                        side_effect=passing_toolchain_preflight,
                    ) as preflight,
                    mock.patch.object(
                        workspace.resources, "acquire_resources",
                        side_effect=AssertionError("unexpected lease acquisition"),
                    ) as acquire,
                ):
                    result = workspace.grabowski_agent_workspace_collect(
                        manifest["workspace_id"]
                    )
                self.assertEqual("role_outcome_unknown", result["state"])
                self.assertEqual("blocked", result["receipt_status"])
                self.assertTrue(result["reconcile_required"])
                self.assertEqual([existing], result["reconcile_roles"])
                self.assertEqual(task_id, result["tasks"][existing]["task_id"])
                self.assertTrue(readonly_calls)
                self.assertTrue(all(readonly_calls))
                start.assert_not_called()
                preflight.assert_not_called()
                acquire.assert_not_called()
                persisted = workspace._manifest(manifest["workspace_id"])
                self.assertIsNone(persisted["tasks"][missing])
                self.assertEqual({}, persisted["task_start_intents"])

    def test_collect_rechecks_newly_started_role_before_sibling(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\n", encoding="utf-8"
        )
        starts = []
        read_only_calls = []

        def role_start(_manifest: dict, role: str, _snapshot: dict) -> dict:
            starts.append(role)
            return {"task_id": f"{role}-task"}

        def task_state(task_id: str, *, read_only: bool = False) -> dict:
            if task_id == "writer-task":
                return {"task_id": task_id, "state": "completed", "terminal": True}
            if task_id == "tests-task":
                read_only_calls.append(read_only)
                return {"task_id": task_id, "state": "outcome_unknown",
                        "terminal": False, "reconcile_required": True}
            return {"task_id": task_id, "state": "running", "terminal": False}

        with (
            mock.patch.object(workspace, "_task_public", side_effect=task_state),
            mock.patch.object(workspace, "_start_role_task", side_effect=role_start),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("role_outcome_unknown", result["state"])
        self.assertEqual(["tests"], result["reconcile_roles"])
        self.assertEqual(["tests"], starts)
        self.assertTrue(read_only_calls)
        self.assertTrue(all(read_only_calls))
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual("tests-task", persisted["tasks"]["tests"])
        self.assertIsNone(persisted["tasks"]["review"])
        self.assertEqual({}, persisted["task_start_intents"])

    def test_collect_reconciles_role_that_becomes_unknown_during_preflight(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\n", encoding="utf-8"
        )
        manifest["tasks"]["tests"] = "tests-task"
        workspace._write_manifest(manifest)
        outcome_changed = False
        observations = []

        def role_status(task_id: str, *, read_only: bool = False) -> dict:
            if task_id == "writer-task":
                return {"task_id": task_id, "state": "completed", "terminal": True}
            if task_id == "tests-task":
                observations.append(read_only)
                return {
                    "task_id": task_id,
                    "state": "outcome_unknown" if outcome_changed else "running",
                    "terminal": False,
                    "reconcile_required": outcome_changed,
                }
            raise AssertionError("unexpected task read")

        def preflight_after_transition(value: dict, role: str, command: list[str]) -> dict:
            nonlocal outcome_changed
            self.assertEqual("review", role)
            outcome_changed = True
            return passing_toolchain_preflight(value, role, command)

        with (
            mock.patch.object(workspace, "_task_public", side_effect=role_status),
            mock.patch.object(
                workspace, "_role_toolchain_preflight",
                side_effect=preflight_after_transition,
            ) as preflight,
            mock.patch.object(workspace, "_start_role_task") as start,
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("role_outcome_unknown", result["state"])
        self.assertEqual(["tests"], result["reconcile_roles"])
        self.assertTrue(result["reconcile_required"])
        self.assertTrue(outcome_changed)
        preflight.assert_called_once()
        self.assertGreaterEqual(len(observations), 2)
        self.assertTrue(all(observations))
        start.assert_not_called()
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual("tests-task", persisted["tasks"]["tests"])
        self.assertIsNone(persisted["tasks"]["review"])
        self.assertEqual({}, persisted["task_start_intents"])

    def test_collect_admission_excludes_real_concurrent_state_mutation(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\n", encoding="utf-8"
        )
        manifest["tasks"]["tests"] = "tests-task"
        workspace._write_manifest(manifest)
        worker_attempted = threading.Event()
        competing_mutation_entered = threading.Event()
        writer_done = threading.Event()
        child_threads = []

        completed_mutation_result = []

        def competing_writer():
            worker_attempted.set()
            try:
                # Real @_serialize_task_mutation entry point: it must not reach
                # even the missing-task validation while the launch holds lock.
                workspace.tasks._set_state("0" * 24, "outcome_unknown")
                completed_mutation_result.append("unexpected_success")
            except ValueError:
                completed_mutation_result.append("missing_task")
            finally:
                competing_mutation_entered.set()
                writer_done.set()

        def role_task_state(task_id: str, *, read_only: bool = False) -> dict:
            if task_id == "writer-task":
                return {"task_id": task_id, "state": "completed", "terminal": True}
            return {"task_id": task_id, "state": "running", "terminal": False}

        def launch_review(_manifest: dict, role: str, _snapshot: dict) -> dict:
            self.assertEqual("review", role)
            # The actual task-start path re-enters the same global lock.
            with workspace.tasks._task_mutation_lock():
                self.assertFalse(competing_mutation_entered.is_set())
            thread = threading.Thread(target=competing_writer, daemon=True)
            child_threads.append(thread)
            thread.start()
            self.assertTrue(worker_attempted.wait(2.0))
            self.assertFalse(
                competing_mutation_entered.wait(0.075),
                "another task-state writer entered between sibling check and launch",
            )
            return {"task_id": "review-task"}

        try:
            with (
                mock.patch.object(workspace, "_task_public", side_effect=role_task_state),
                mock.patch.object(workspace, "_start_role_task", side_effect=launch_review),
                mock.patch.object(workspace.operator, "_require_operator_mutation"),
            ):
                result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
            self.assertEqual("collecting", result["state"])
            self.assertEqual(["review"], result["started_roles"])
        finally:
            for thread in child_threads:
                thread.join(timeout=2.0)
        self.assertTrue(writer_done.is_set())
        self.assertTrue(competing_mutation_entered.is_set())
        self.assertEqual(["missing_task"], completed_mutation_result)

    def _persist_sibling_for_collect_admission(self) -> str:
        """Create one real schema-v5 task row; do not start a systemd unit."""
        task_id = "a" * 24
        unit = f"grabowski-task-{task_id}-a1.service"
        with workspace.tasks._database_connection() as connection:
            connection.execute(
                """
                INSERT INTO tasks(
                    task_id, host, unit, attempt, state, resume_policy,
                    argv_json, argv_sha256, cwd, runtime_seconds,
                    cpu_weight, io_weight, memory_max_bytes,
                    created_at_unix, updated_at_unix, launcher_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (task_id, "heim-pc", unit, 1, "running", "never",
                 '["/bin/true"]', "b" * 64, str(self.git.writer),
                 600, 100, 100, None, 1, 1, "{}"),
            )
        return task_id

    def test_collect_real_sibling_peek_blocks_live_unpersisted_unknown(self) -> None:
        task_id = self._persist_sibling_for_collect_admission()
        for existing in workspace.READ_ONLY_ROLES:
            for rootbroker in (False, True):
                with self.subTest(existing=existing, rootbroker=rootbroker):
                    # Test both role-order permutations and the fail-closed rootbroker.
                    with workspace.tasks._database_connection() as connection:
                        connection.execute(
                            "UPDATE tasks SET execution_backend=?, systemd_scope=?, "
                            "state='running' WHERE task_id=?",
                            ("systemd-root-broker" if rootbroker else "systemd-user",
                             "system" if rootbroker else "user", task_id),
                        )
                    manifest = self.manifest()
                    (self.git.writer / "src" / "app.py").write_text(
                        "dirty = True\n", encoding="utf-8"
                    )
                    missing = "review" if existing == "tests" else "tests"
                    manifest["tasks"][existing] = task_id
                    workspace._write_manifest(manifest)
                    before_store = workspace.tasks.TASK_DB.read_bytes()
                    observed = {
                        "state": "outcome_unknown",
                        "properties": {},
                        "observed_at_unix": workspace.tasks._now(),
                    }

                    with (
                        mock.patch.object(
                            workspace.tasks, "grabowski_task_status",
                            return_value={"task_id": "writer-task",
                                          "state": "completed", "terminal": True},
                        ) as refresh,
                        mock.patch.object(
                            workspace.tasks, "_resolve_task_dispatch_host",
                            return_value=("heim-pc", {"transport": "local"}, False),
                        ),
                        mock.patch.object(
                            workspace.tasks, "_observe", return_value=observed
                        ) as observer,
                        mock.patch.object(
                            workspace.tasks, "grabowski_task_peek",
                            wraps=workspace.tasks.grabowski_task_peek,
                        ) as peek,
                        mock.patch.object(workspace, "_start_role_task") as start,
                        mock.patch.object(
                            workspace, "_role_toolchain_preflight",
                            side_effect=AssertionError("blocked sibling must not preflight"),
                        ) as preflight,
                        mock.patch.object(workspace.operator, "_require_operator_mutation"),
                    ):
                        result = workspace.grabowski_agent_workspace_collect(
                            manifest["workspace_id"]
                        )
                    self.assertEqual("role_outcome_unknown", result["state"])
                    self.assertEqual("blocked", result["receipt_status"])
                    self.assertEqual([existing], result["reconcile_roles"])
                    self.assertEqual(task_id, result["tasks"][existing]["task_id"])
                    self.assertEqual("running", result["tasks"][existing]["persisted_state"])
                    self.assertEqual(
                        "observation_error" if rootbroker else "outcome_unknown",
                        result["tasks"][existing]["state"],
                    )
                    self.assertTrue(result["tasks"][existing]["reconcile_required"])
                    peek.assert_called()
                    if rootbroker:
                        observer.assert_not_called()
                    else:
                        observer.assert_called()
                    refresh.assert_called_once_with("writer-task")
                    preflight.assert_not_called()
                    start.assert_not_called()
                    self.assertEqual(before_store, workspace.tasks.TASK_DB.read_bytes())
                    persisted = workspace._manifest(manifest["workspace_id"])
                    self.assertIsNone(persisted["tasks"][missing])
                    self.assertEqual({}, persisted["task_start_intents"])

    def test_collect_real_task_state_writer_waits_for_locked_live_peek_and_launch(self) -> None:
        task_id = self._persist_sibling_for_collect_admission()
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\n", encoding="utf-8"
        )
        manifest["tasks"]["tests"] = task_id
        workspace._write_manifest(manifest)
        real_peek = workspace.tasks.grabowski_task_peek
        live_peeks = []
        writer_attempted = threading.Event()
        writer_done = threading.Event()
        worker_errors = []
        worker_threads = []
        role_started = []
        finished_before_launch = []
        class ReachedRoleLaunch(Exception):
            pass

        def competing_writer():
            writer_attempted.set()
            try:
                workspace.tasks._set_state(task_id, "outcome_unknown")
            except Exception as exc:
                worker_errors.append(type(exc).__name__)
            finally:
                writer_done.set()

        def synchronized_peek(identifier: str) -> dict:
            value = real_peek(identifier)
            live_peeks.append(value)
            if identifier == task_id and len(live_peeks) == 2:
                thread = threading.Thread(target=competing_writer, daemon=True)
                worker_threads.append(thread)
                thread.start()
                self.assertTrue(writer_attempted.wait(2.0))
                # If the final observation was moved outside the lock, the
                # real _set_state writer could commit before role launch.
                finished_before_launch.append(writer_done.wait(0.1))
            return value

        def record_launch(_manifest: dict, role: str, _snapshot: dict) -> dict:
            role_started.append(role)
            self.assertEqual("review", role)
            self.assertEqual(2, len(live_peeks))
            self.assertFalse(writer_done.is_set())
            with workspace.tasks._task_mutation_lock():
                pass  # real nested acquisition must be reentrant
            raise ReachedRoleLaunch()

        try:
            with (
                mock.patch.object(
                    workspace.tasks, "grabowski_task_status",
                    return_value={"task_id": "writer-task", "state": "completed"},
                ),
                mock.patch.object(
                    workspace.tasks, "_resolve_task_dispatch_host",
                    return_value=("heim-pc", {"transport": "local"}, False),
                ),
                mock.patch.object(
                    workspace.tasks, "_observe",
                    return_value={"state": "running", "properties": {},
                                  "observed_at_unix": workspace.tasks._now()},
                ),
                mock.patch.object(
                    workspace.tasks, "grabowski_task_peek", side_effect=synchronized_peek,
                ),
                mock.patch.object(workspace, "_start_role_task", side_effect=record_launch),
                mock.patch.object(workspace.operator, "_require_operator_mutation"),
            ):
                with self.assertRaises(ReachedRoleLaunch):
                    workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        finally:
            for thread in worker_threads:
                thread.join(timeout=2.0)
        self.assertEqual(["review"], role_started)
        self.assertEqual([False], finished_before_launch)
        self.assertTrue(writer_done.is_set())
        self.assertFalse(worker_errors, worker_errors)
        self.assertEqual(
            "outcome_unknown",
            workspace.tasks._row_raw(task_id)["state"],
        )

    def test_collect_role_launch_serializes_reconciliation_and_start(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\n", encoding="utf-8"
        )
        held = False
        observations = []
        starts = []

        @contextmanager
        def task_mutation_guard():
            nonlocal held
            self.assertFalse(held)
            held = True
            try:
                yield
            finally:
                held = False

        def task_state(task_id: str, *, read_only: bool = False) -> dict:
            if task_id == "writer-task":
                return {"task_id": task_id, "state": "completed", "terminal": True}
            if read_only:
                observations.append((task_id, held))
            return {"task_id": task_id, "state": "running", "terminal": False}

        def role_start(_manifest: dict, role: str, _snapshot: dict) -> dict:
            starts.append((role, held, list(observations)))
            return {"task_id": f"{role}-task"}

        with (
            mock.patch.object(
                workspace.tasks, "_task_mutation_lock", side_effect=task_mutation_guard
            ),
            mock.patch.object(workspace, "_task_public", side_effect=task_state),
            mock.patch.object(workspace, "_start_role_task", side_effect=role_start),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("collecting", result["state"])
        self.assertEqual(["tests", "review"], [role for role, _, _ in starts])
        self.assertTrue(all(under_lock for _, under_lock, _ in starts))
        self.assertTrue(
            any(task_id == "tests-task" and under_lock
                for task_id, under_lock in starts[-1][2])
        )

    def test_collect_starts_both_roles_when_no_uncertain_outcome(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\n", encoding="utf-8"
        )
        started = []

        def role_start(_manifest: dict, role: str, _snapshot: dict) -> dict:
            started.append(role)
            return {"task_id": f"{role}-task"}

        def task_state(task_id: str, *, read_only: bool = False) -> dict:
            if task_id == "writer-task":
                return {"task_id": task_id, "state": "completed", "terminal": True}
            return {"task_id": task_id, "state": "running", "terminal": False}

        with (
            mock.patch.object(workspace, "_task_public", side_effect=task_state),
            mock.patch.object(workspace, "_start_role_task", side_effect=role_start),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("collecting", result["state"])
        self.assertEqual(["tests", "review"], started)
        self.assertEqual(["tests", "review"], result["started_roles"])

    def test_collect_unknown_role_outcome_blocks_instead_of_polling(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\\n", encoding="utf-8")
        role_ids = iter([{"task_id": "tests-task"}, {"task_id": "review-task"}])
        with (
            mock.patch.object(
                workspace,
                "_task_public",
                return_value={"task_id": "writer-task", "state": "completed", "terminal": True},
            ),
            mock.patch.object(
                workspace, "_start_role_task", side_effect=lambda *_: next(role_ids)
            ),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            first = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("collecting", first["state"])

        def task_state(task_id: str) -> dict:
            if task_id == "tests-task":
                return {
                    "task_id": task_id,
                    "state": "outcome_unknown",
                    "terminal": False,
                    "reconcile_required": True,
                }
            return {
                "task_id": task_id,
                "state": "completed" if task_id == "writer-task" else "running",
                "terminal": task_id == "writer-task",
            }

        with (
            mock.patch.object(workspace, "_task_public", side_effect=task_state),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
        ):
            second = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual("role_outcome_unknown", second["state"])
        self.assertEqual("blocked", second["receipt_status"])
        self.assertTrue(second["reconcile_required"])
        self.assertEqual(["tests"], second["reconcile_roles"])
        self.assertFalse(second["tasks"]["tests"]["terminal"])

    def test_unobserved_rootbroker_task_remains_nonterminal_in_workspace(self) -> None:
        task_id = "root-task"
        peek = {
            "task_id": task_id,
            "host": "heim-pc",
            "unit": "root.service",
            "state": "outcome_unknown",
            "persisted_state": "running",
            "observation_mode": "persisted_only_rootbroker_not_probed",
            "observation_unavailable_reason": "privileged_broker_requires_mutation_gate",
            "reconcile_required": True,
        }
        with (
            mock.patch.object(workspace.tasks, "grabowski_task_peek", return_value=peek) as reader,
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                side_effect=AssertionError("read-only status may not refresh a rootbroker task"),
            ) as mutating_reader,
        ):
            public = workspace._task_public(task_id, read_only=True)
        reader.assert_called_once_with(task_id)
        mutating_reader.assert_not_called()
        self.assertEqual("outcome_unknown", public["state"])
        self.assertFalse(public["terminal"])
        self.assertEqual("running", public["persisted_state"])
        self.assertEqual("persisted_only_rootbroker_not_probed", public["observation_mode"])
        self.assertEqual(
            "privileged_broker_requires_mutation_gate",
            public["observation_unavailable_reason"],
        )
        self.assertTrue(public["reconcile_required"])

    def test_unknown_mutating_task_result_cannot_finish_role(self) -> None:
        with mock.patch.object(
            workspace.tasks,
            "grabowski_task_status",
            return_value={"state": "outcome_unknown"},
        ) as task_status:
            public = workspace._task_public("unknown-task")
        task_status.assert_called_once_with("unknown-task")
        self.assertEqual("outcome_unknown", public["state"])
        self.assertFalse(public["terminal"])
        self.assertTrue(public["reconcile_required"])

    def test_cleanup_persisted_unknown_task_is_nonterminal_without_probe(self) -> None:
        task_id = "root-task"
        row = {
            "task_id": task_id,
            "host": "heim-pc",
            "unit": "root.service",
            "state": "outcome_unknown",
            "attempt": 1,
            "resume_policy": "never",
            "argv_sha256": "a" * 64,
            "cwd": str(self.git.writer),
        }
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = row
        with (
            mock.patch.object(
                workspace.checkouts, "_readonly_connection", return_value=connection
            ) as reader,
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                side_effect=AssertionError("cleanup must not refresh status"),
            ) as mutating_reader,
        ):
            public = workspace._workspace_cleanup_task_public(task_id)
        reader.assert_called_once_with(workspace.tasks.TASK_DB)
        mutating_reader.assert_not_called()
        connection.close.assert_called_once_with()
        self.assertEqual("outcome_unknown", public["state"])
        self.assertFalse(public["terminal"])
        self.assertTrue(public["reconcile_required"])

    def test_cleanup_persisted_rootbroker_terminal_is_not_live_truth(self) -> None:
        task_id = "persisted-rootbroker-terminal"
        row = {
            "task_id": task_id, "host": "heim-pc", "unit": "root.service",
            "state": "completed", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-root-broker", "systemd_scope": "system",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = row
        with (
            mock.patch.object(
                workspace.checkouts, "_readonly_connection", return_value=connection
            ) as reader,
            mock.patch.object(
                workspace.tasks, "grabowski_task_status",
                side_effect=AssertionError("cleanup read cannot mutate"),
            ) as status,
            mock.patch.object(
                workspace.tasks, "_observe",
                side_effect=AssertionError("cleanup read cannot probe privileged unit"),
            ) as observe,
        ):
            public = workspace._workspace_cleanup_task_public(task_id)
        reader.assert_called_once_with(workspace.tasks.TASK_DB)
        connection.close.assert_called_once_with()
        status.assert_not_called()
        observe.assert_not_called()
        self.assertEqual("completed", public["persisted_state"])
        self.assertEqual("observation_error", public["state"])
        self.assertFalse(public["terminal"])
        self.assertTrue(public["reconcile_required"])

    def test_cleanup_remote_and_unresolved_terminal_task_fail_closed(self) -> None:
        row = {
            "task_id": "ssh-task", "host": "remote", "unit": "remote.service",
            "state": "completed", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = row
        for case, observer in (
            ("ssh", ("remote", {"transport": "ssh"}, False)),
            ("unknown", ValueError("Unknown fleet host")),
        ):
            with (
                self.subTest(case=case),
                mock.patch.object(
                    workspace.checkouts, "_readonly_connection", return_value=connection
                ),
                mock.patch.object(
                    workspace.tasks, "_resolve_task_dispatch_host",
                    side_effect=observer if isinstance(observer, Exception) else None,
                    return_value=None if isinstance(observer, Exception) else observer,
                ),
                mock.patch.object(
                    workspace.tasks, "grabowski_task_status",
                    side_effect=AssertionError("cleanup read cannot refresh"),
                ),
                mock.patch.object(
                    workspace.tasks, "_observe",
                    side_effect=AssertionError("cleanup read cannot probe"),
                ),
            ):
                public = workspace._workspace_cleanup_task_public("ssh-task")
            self.assertEqual("completed", public["persisted_state"])
            self.assertEqual("observation_error", public["state"])
            self.assertFalse(public["terminal"])
            self.assertTrue(public["reconcile_required"])

    def test_cleanup_local_terminal_transport_flip_cannot_launch_ssh(self) -> None:
        task_id = "3" * 24
        row = {
            "task_id": task_id, "host": "local", "unit": f"grabowski-task-{task_id}-a1.service",
            "state": "completed", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = row
        with (
            mock.patch.object(
                workspace.checkouts, "_readonly_connection", return_value=connection
            ),
            mock.patch.object(
                workspace.tasks, "_resolve_task_dispatch_host",
                side_effect=[
                    ("local", {"transport": "local", "target": "local", "enabled": True}, False),
                    ("remote", {"transport": "ssh", "target": "remote", "enabled": True}, False),
                ],
            ) as resolve,
            mock.patch.object(
                workspace.tasks.operator, "_run",
                return_value={"returncode": 0, "stdout": "", "stderr": ""},
            ) as local,
            mock.patch.object(
                workspace.tasks.fleet, "run_fleet_host",
                side_effect=AssertionError("cleanup reached SSH process"),
            ) as ssh,
            mock.patch.object(
                workspace.tasks.fleet, "run_fleet_task_unit_show",
                side_effect=AssertionError("cleanup reached SSH fallback"),
            ) as fallback,
            mock.patch.object(
                workspace.tasks, "_classify_observation", return_value="completed"
            ),
        ):
            public = workspace._workspace_cleanup_task_public(task_id)
        self.assertEqual("completed", public["state"])
        self.assertTrue(public["terminal"])
        self.assertFalse(public["reconcile_required"])
        resolve.assert_called_once()
        local.assert_called_once()
        ssh.assert_not_called()
        fallback.assert_not_called()

    def test_cleanup_cancelled_task_requires_quiescent_bound_local_unit(self) -> None:
        task_id = "c" * 24
        row = {
            "task_id": task_id, "host": "local",
            "unit": f"grabowski-task-{task_id}-a1.service",
            "state": "cancelled", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        quiescent = {
            "state": "completed",
            "properties": {"LoadState": "loaded", "ActiveState": "inactive", "Result": "success"},
            "probe": {"returncode": 0, "timed_out": False},
            "observer": {"kind": "bound-local-user-systemd-show-v1", "transport": "local"},
        }
        cases = [
            ("completed_quiescent", {}, True),
            ("failed_quiescent", {
                "state": "failed",
                "properties": {"LoadState": "loaded", "ActiveState": "failed", "Result": "exit-code"},
            }, True),
            ("still_running", {
                "state": "running",
                "properties": {"LoadState": "loaded", "ActiveState": "active", "Result": "success"},
            }, False),
            ("spoofed_terminal_while_active", {
                "properties": {"LoadState": "loaded", "ActiveState": "active", "Result": "success"},
            }, False),
            ("unknown_live_outcome", {"state": "outcome_unknown"}, False),
            ("unloaded_unit", {
                "properties": {"LoadState": "not-found", "ActiveState": "inactive", "Result": "success"},
            }, False),
            ("failed_probe", {"probe": {"returncode": 1, "timed_out": False}}, False),
            ("unbound_observer", {
                "observer": {"kind": "fleet-dispatch-v1", "transport": "local"},
            }, False),
            ("incomplete_observation", {"properties": {}}, False),
        ]
        for name, changes, terminal in cases:
            with self.subTest(case=name):
                observation = {**quiescent, **changes}
                first = mock.Mock()
                second = mock.Mock()
                first.execute.return_value.fetchone.return_value = row
                second.execute.return_value.fetchone.return_value = row
                with (
                    mock.patch.object(
                        workspace.checkouts, "_readonly_connection",
                        side_effect=[first, second]
                    ) as reads,
                    mock.patch.object(
                        workspace.tasks, "_resolve_task_dispatch_host",
                        return_value=(
                            "local", {"transport": "local", "target": "local", "enabled": True}, False
                        ),
                    ),
                    mock.patch.object(
                        workspace.tasks, "_observe", return_value=observation
                    ) as observed,
                    mock.patch.object(
                        workspace.tasks, "grabowski_task_status",
                        side_effect=AssertionError("cleanup may not mutate task state"),
                    ) as mutate,
                ):
                    public = workspace._workspace_cleanup_task_public(task_id)
                observed.assert_called_once_with(row, bound_local_user=True)
                first.close.assert_called_once()
                if terminal:
                    second.close.assert_called_once()
                    self.assertEqual(2, reads.call_count)
                else:
                    second.close.assert_not_called()
                    self.assertEqual(1, reads.call_count)
                mutate.assert_not_called()
                self.assertEqual("cancelled", public["persisted_state"])
                self.assertEqual(terminal, public["terminal"])
                self.assertEqual(not terminal, public["reconcile_required"])
                self.assertEqual(
                    "cancelled" if terminal else "observation_error", public["state"]
                )

    def test_cleanup_cancelled_remote_task_never_launches_probe(self) -> None:
        task_id = "d" * 24
        row = {
            "task_id": task_id, "host": "remote", "unit": "remote.service",
            "state": "cancelled", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = row
        with (
            mock.patch.object(workspace.checkouts, "_readonly_connection", return_value=connection),
            mock.patch.object(
                workspace.tasks, "_resolve_task_dispatch_host",
                return_value=("remote", {"transport": "ssh", "target": "remote", "enabled": True}, False),
            ),
            mock.patch.object(
                workspace.tasks, "_observe",
                side_effect=AssertionError("cleanup cannot launch remote task probe"),
            ) as remote,
        ):
            public = workspace._workspace_cleanup_task_public(task_id)
        remote.assert_not_called()
        self.assertEqual("observation_error", public["state"])
        self.assertFalse(public["terminal"])
        self.assertTrue(public["reconcile_required"])

    def test_cleanup_rejects_concurrent_task_attempt_after_live_terminal_probe(self) -> None:
        task_id = "4" * 24
        old_row = {
            "task_id": task_id, "host": "local",
            "unit": f"grabowski-task-{task_id}-a1.service",
            "state": "completed", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        new_row = {
            **old_row,
            "unit": f"grabowski-task-{task_id}-a2.service",
            "state": "running",
            "attempt": 2,
        }
        first, second = mock.Mock(), mock.Mock()
        first.execute.return_value.fetchone.return_value = old_row
        second.execute.return_value.fetchone.return_value = new_row
        local_host = (
            "local", {"transport": "local", "target": "local", "enabled": True},
            False,
        )
        with (
            mock.patch.object(
                workspace.checkouts, "_readonly_connection",
                side_effect=[first, second],
            ) as reads,
            mock.patch.object(
                workspace.tasks, "_resolve_task_dispatch_host",
                return_value=local_host,
            ),
            mock.patch.object(
                workspace.tasks, "_observe", return_value={"state": "completed"}
            ) as probe,
            mock.patch.object(
                workspace.tasks, "_set_state",
                side_effect=AssertionError("cleanup must never mutate task state"),
            ) as persist,
        ):
            public = workspace._workspace_cleanup_task_public(task_id)
        probe.assert_called_once()
        self.assertFalse(public["terminal"])
        self.assertEqual("observation_error", public["state"])
        self.assertTrue(public["reconcile_required"])
        self.assertEqual("completed", public["persisted_state"])
        self.assertEqual(2, reads.call_count)
        first.close.assert_called_once()
        second.close.assert_called_once()
        persist.assert_not_called()

    def test_cleanup_local_terminal_cannot_use_persisted_state_without_live_confirmation(self) -> None:
        task_id = "1" * 24
        row = {
            "task_id": task_id, "host": "local", "unit": "local-task.service",
            "state": "completed", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = row
        local_host = ("local",
                      {"transport": "local", "target": "local", "enabled": True},
                      False)
        with (
            mock.patch.object(
                workspace.checkouts, "_readonly_connection", return_value=connection
            ),
            mock.patch.object(
                workspace.tasks, "_resolve_task_dispatch_host", return_value=local_host
            ),
            mock.patch.object(
                workspace.tasks, "_observe", return_value={"state": "running"}
            ) as live_probe,
            mock.patch.object(
                workspace.tasks, "grabowski_task_status",
                side_effect=AssertionError("cleanup cannot persist task state"),
            ),
        ):
            public = workspace._workspace_cleanup_task_public(task_id)
        live_probe.assert_called_once()
        self.assertEqual("completed", public["persisted_state"])
        self.assertEqual("observation_error", public["state"])
        self.assertFalse(public["terminal"])
        self.assertTrue(public["reconcile_required"])

    def test_cleanup_local_terminal_probe_error_blocks_cleanup(self) -> None:
        task_id = "2" * 24
        row = {
            "task_id": task_id, "host": "local", "unit": "local-task.service",
            "state": "completed", "attempt": 1, "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": "a" * 64, "cwd": str(self.git.writer),
        }
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = row
        with (
            mock.patch.object(
                workspace.checkouts, "_readonly_connection", return_value=connection
            ),
            mock.patch.object(
                workspace.tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local", "target": "local", "enabled": True}, False),
            ),
            mock.patch.object(
                workspace.tasks, "_observe", side_effect=RuntimeError("systemd unavailable")
            ) as probe,
        ):
            public = workspace._workspace_cleanup_task_public(task_id)
        probe.assert_called_once()
        self.assertEqual("observation_error", public["state"])
        self.assertEqual("completed", public["persisted_state"])
        self.assertFalse(public["terminal"])
        self.assertTrue(public["reconcile_required"])

    def test_task_public_reads_persisted_state_without_status_refresh(self) -> None:
        task_db = workspace.tasks.TASK_DB
        task_db.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(task_db) as connection:
            connection.execute(
                """
                CREATE TABLE tasks(
                    task_id TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    unit TEXT NOT NULL,
                    state TEXT NOT NULL,
                    attempt INTEGER NOT NULL,
                    resume_policy TEXT NOT NULL,
                    argv_sha256 TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    execution_backend TEXT NOT NULL,
                    systemd_scope TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    "writer-task",
                    "heim-pc",
                    "writer.service",
                    "completed",
                    1,
                    "never",
                    "a" * 64,
                    str(self.git.writer),
                    "systemd-user",
                    "user",
                ),
            )
        with (
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                side_effect=AssertionError("cleanup planning must not refresh task state"),
            ) as task_status,
            mock.patch.object(
                workspace.tasks, "_resolve_task_dispatch_host",
                return_value=("heim-pc",
                              {"transport": "local", "target": "local", "enabled": True},
                              False),
            ) as resolver,
            mock.patch.object(
                workspace.tasks, "_observe", return_value={"state": "completed"}
            ) as observe,
        ):
            public = workspace._workspace_cleanup_task_public("writer-task")
        task_status.assert_not_called()
        resolver.assert_called_once_with("heim-pc")
        observe.assert_called_once()
        self.assertEqual(public["state"], "completed")
        self.assertTrue(public["terminal"])
        self.assertEqual(public["unit"], "writer.service")

    def test_cleanup_checkout_coordination_includes_branch_scoped_snapshot_and_tasks(self) -> None:
        branch = "feat/writer"
        branch_key = f"repo:{self.git.repo}:branch:{branch}"
        branch_task = {"task_id": "branch-only-task", "blocking": True}
        base = {
            "resource_leases": [],
            "tasks": [branch_task],
            "processes": [],
            "blocking": True,
            "blocking_counts": {
                "resource_leases": 0,
                "tasks": 1,
                "processes": 0,
            },
        }
        snapshot = {
            "complete": True,
            "error": None,
            "by_key": {
                branch_key: {
                    "resource_key": branch_key,
                    "owner_id": "foreign-owner",
                }
            },
            "by_owner": {},
        }
        with mock.patch.object(
            workspace.checkouts,
            "_linked_checkout_coordination",
            return_value=base,
        ) as linked:
            result = workspace._workspace_cleanup_checkout_coordination(
                self.git.writer,
                self.git.repo,
                self.git.repo / ".git",
                branch=branch,
                owner_id="workspace-owner",
                resource_snapshot=snapshot,
            )

        linked.assert_called_once_with(
            self.git.writer,
            self.git.repo,
            self.git.repo / ".git",
            branch=branch,
            owner_id="workspace-owner",
            include_processes=True,
            include_tasks=True,
            include_resources=False,
        )
        self.assertEqual(
            [item["resource_key"] for item in result["resource_leases"]],
            [branch_key],
        )
        self.assertEqual(result["tasks"], [branch_task])
        self.assertTrue(result["blocking"])
        self.assertEqual(result["blocking_counts"]["resource_leases"], 1)
        self.assertEqual(result["blocking_counts"]["tasks"], 1)

    def test_lifecycle_effect_release_requires_durable_terminal_manifest_reference(self) -> None:
        manifest = self._closed_cleanup_manifest()
        identifier = manifest["workspace_id"]
        intent_id = "intent-durable-release"
        effect_kind = "workspace_archive"
        execution_id = f"{identifier}:{effect_kind}:{intent_id}"
        context = {
            "workspace_id": identifier,
            "intent_id": intent_id,
            "effect_kind": effect_kind,
            "execution_id": execution_id,
            "plan": {"plan_sha256": "a" * 64},
            "revalidation": {"revalidation_sha256": "b" * 64},
            "lease_owner": "effect-owner",
            "gate_resource": "operation:workspace-effect-test",
        }
        ready_reference = {
            "effect_kind": effect_kind,
            "execution_id": execution_id,
            "plan_sha256": "a" * 64,
            "revalidation_sha256": "b" * 64,
            "status": "ready",
        }
        manifest["workspace_cleanup_intent"] = {
            "intent_id": intent_id,
            "lifecycle_effects": {effect_kind: ready_reference},
        }
        workspace._write_manifest(manifest)
        with mock.patch.object(
            workspace.resources, "release_resources"
        ) as release:
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError,
                "cannot be released before exact terminal evidence is durable",
            ):
                workspace._workspace_lifecycle_effect_release(context)
            release.assert_not_called()

        terminal_reference = {
            **ready_reference,
            "status": "succeeded",
            "receipt_sha256": "c" * 64,
        }
        manifest["workspace_cleanup_intent"]["lifecycle_effects"][
            effect_kind
        ] = terminal_reference
        workspace._write_manifest(manifest)
        with mock.patch.object(
            workspace.resources, "release_resources"
        ) as release:
            workspace._workspace_lifecycle_effect_release(context)
        release.assert_called_once_with(
            "effect-owner", ["operation:workspace-effect-test"]
        )

        manifest.pop("workspace_cleanup_intent", None)
        manifest["workspace_cleanup_receipt"] = {
            "lifecycle_effects": {effect_kind: terminal_reference}
        }
        workspace._write_manifest(manifest)
        with mock.patch.object(
            workspace.resources, "release_resources"
        ) as release:
            workspace._workspace_lifecycle_effect_release(context)
        release.assert_called_once_with(
            "effect-owner", ["operation:workspace-effect-test"]
        )

    def test_cleanup_plan_reads_resource_lease_snapshot_once(self) -> None:
        manifest = self._closed_cleanup_manifest()
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                return_value=[],
            ) as read_leases,
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
        read_leases.assert_called_once_with()
        self.assertEqual(report["summary"]["eligible_count"], 1)

    def test_cleanup_plan_blocks_when_resource_snapshot_is_unavailable(self) -> None:
        manifest = self._closed_cleanup_manifest()
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                side_effect=RuntimeError("resource snapshot unavailable"),
            ),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertFalse(plan["eligible"])
        self.assertIn(
            "workspace_resource_outcome_unknown",
            {item["code"] for item in plan["blockers"]},
        )

    def test_cleanup_plan_marks_closed_clean_linked_worktree_eligible(self) -> None:
        manifest = self._closed_cleanup_manifest()
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
        plan = report["plans"][0]
        self.assertTrue(plan["eligible"])
        self.assertFalse(plan["execution_authorized"])
        self.assertTrue(plan["historical_evidence_preserved"])
        self.assertFalse(plan["workspace_state_deleted"])
        self.assertEqual(report["summary"]["eligible_count"], 1)

    def test_cleanup_plan_rechecks_closed_workspace_live_state(self) -> None:
        manifest = self._closed_cleanup_manifest()
        manifest["tasks"]["writer"] = "writer-task"
        workspace._write_manifest(manifest)
        live_key = manifest["resources"]["lease_keys"][0]
        live_lease = {
            "resource_key": live_key,
            "owner_id": manifest["resources"]["owner_id"],
            "expires_at_unix": int(time.time()) + 1000,
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace,
                "_workspace_cleanup_task_public",
                return_value={
                    "task_id": "writer-task",
                    "state": "running",
                    "terminal": False,
                },
            ),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                return_value=[live_lease],
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertEqual(
            plan["liveness"]["source"],
            "live_runtime_after_complete_close_receipt",
        )
        self.assertEqual(plan["liveness"]["execution_live_roles"], ["writer"])
        self.assertEqual(plan["liveness"]["live_resource_keys"], [live_key])
        blocker_codes = {item["code"] for item in plan["blockers"]}
        self.assertIn("workspace_tasks_nonterminal", blocker_codes)
        self.assertIn("workspace_resources_live", blocker_codes)
        self.assertFalse(plan["eligible"])

    def test_cleanup_plan_blocks_foreign_exact_lease_after_close(self) -> None:
        manifest = self._closed_cleanup_manifest()
        lease_key = manifest["resources"]["lease_keys"][0]
        foreign_lease = {
            "resource_key": lease_key,
            "owner_id": "operator:foreign",
            "expires_at_unix": int(time.time()) + 1000,
            "metadata_sha256": "a" * 64,
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                return_value=[foreign_lease],
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertFalse(plan["eligible"])
        self.assertEqual(plan["liveness"]["exact_resource_keys_checked"], [lease_key])
        self.assertEqual(plan["liveness"]["live_resource_keys"], [lease_key])
        self.assertIn(
            "workspace_resources_live",
            {item["code"] for item in plan["blockers"]},
        )

    def test_workspace_lifecycle_classification_binds_exact_lease_readback(self) -> None:
        manifest = self._closed_cleanup_manifest()
        lease_key = manifest["resources"]["lease_keys"][0]
        lease = {
            "resource_key": lease_key,
            "owner_id": "operator:foreign",
            "expires_at_unix": int(time.time()) + 1000,
            "metadata_sha256": "a" * 64,
        }
        with (
            mock.patch.object(
                workspace.resources,
                "list_resources",
                return_value=[],
            ),
            mock.patch.object(
                workspace.resources,
                "inspect_resource",
                return_value=lease,
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=False),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
            mock.patch.object(
                workspace.checkouts,
                "grabowski_checkout_inventory",
                return_value={"worktrees": []},
            ),
        ):
            cleanup_plan = workspace._workspace_lifecycle_cleanup_plan(manifest)
            result = workspace._workspace_lifecycle_classification(
                manifest,
                cleanup_plan,
                observed_at_unix=int(time.time()),
            )
        lease_projection = result["source_projections"]["lease"]
        self.assertEqual(
            lease_projection["value"]["required_resource_keys"],
            [lease_key],
        )
        self.assertEqual(
            lease_projection["value"]["exact_inspections"][0]["lease"]["owner_id"],
            "operator:foreign",
        )
        self.assertEqual(result["classification"], "blocking")
        self.assertIn("active_lease", result["reason_codes"])

    def test_cleanup_plan_blocks_open_workspace(self) -> None:
        manifest = self.manifest()
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
        plan = report["plans"][0]
        self.assertFalse(plan["eligible"])
        self.assertIn("workspace_not_closed", {item["code"] for item in plan["blockers"]})

    def test_cleanup_plan_blocks_shared_worktree_referenced_by_open_workspace(self) -> None:
        manifest = self._closed_cleanup_manifest()
        shared = dict(manifest)
        shared["workspace_id"] = "gaw-shared-open-workspace-0001"
        shared["close_receipt"] = None
        shared_dir = self.state / shared["workspace_id"]
        shared_dir.mkdir()
        workspace._atomic_json(shared_dir / "manifest.json", shared)
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
        plan = report["plans"][0]
        blocker = next(
            item
            for item in plan["blockers"]
            if item["code"] == "worktree_referenced_by_open_workspace"
        )
        self.assertEqual(blocker["workspace_ids"], [shared["workspace_id"]])
        self.assertFalse(plan["eligible"])

    def test_cleanup_plan_blocks_dirty_worktree(self) -> None:
        manifest = self._closed_cleanup_manifest()
        (self.git.writer / "src" / "app.py").write_text("dirty = True\n", encoding="utf-8")
        with mock.patch.object(workspace.operator, "_require_operator_capability"):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
        plan = report["plans"][0]
        self.assertFalse(plan["eligible"])
        self.assertIn("checkout_not_clean_linked", {item["code"] for item in plan["blockers"]})
        self.assertTrue(self.git.writer.exists())

    def test_cleanup_archives_removes_and_preserves_workspace_evidence_idempotently(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-state"
        patches = [
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_state / "checkouts.sqlite3"),
            mock.patch.object(workspace.checkouts, "ARCHIVE_ROOT", checkout_state / "archives"),
            mock.patch.object(workspace.checkouts, "CHECKOUT_LOCK", checkout_state / "checkouts.lock"),
            mock.patch.object(workspace.checkouts.resources, "RESOURCE_DB", checkout_state / "resources.sqlite3"),
            mock.patch.object(workspace.checkouts.tasks, "TASK_DB", checkout_state / "tasks.sqlite3"),
            mock.patch.object(workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_capability"),
            mock.patch.object(workspace.checkouts.base, "_append_audit"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ]
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11]:
            workspace.checkouts.grabowski_checkout_retain(
                repo=manifest["repository"],
                checkout_path=manifest["writer_worktree"],
                owner_id=manifest["resources"]["owner_id"],
                purpose="active workspace retention",
                retention_until_unix=int(time.time()) + 3600,
                expected_head=self.git.base,
                expected_branch=manifest["writer_branch"],
            )
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
            plan = report["plans"][0]
            self.assertTrue(plan["eligible"])
            self.assertTrue(plan["archive_eligible"])
            self.assertFalse(plan["physical_cleanup_eligible"])
            self.assertEqual(plan["lifecycle_state"], "archive_eligible")
            archived = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(archived["state"], "archived_waiting_for_cleanup")
            self.assertTrue(archived["requires_fresh_cleanup_plan"])
            self.assertTrue(self.git.writer.exists())
            with mock.patch.object(
                workspace.checkouts,
                "_load_archive",
                side_effect=ValueError("simulated missing archive"),
            ):
                invalid_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                    [manifest["workspace_id"]]
                )["plans"][0]
            self.assertFalse(invalid_plan["eligible"])
            self.assertEqual(
                invalid_plan["lifecycle_state"], "archive_state_unverified"
            )
            self.assertIn(
                "cleanup_archive_state_unverified",
                {item["code"] for item in invalid_plan["blockers"]},
            )
            waiting_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertFalse(waiting_plan["eligible"])
            self.assertFalse(waiting_plan["archive_eligible"])
            self.assertFalse(waiting_plan["physical_cleanup_eligible"])
            self.assertEqual(
                waiting_plan["lifecycle_state"], "archived_waiting_for_cleanup"
            )
            self.assertNotEqual(waiting_plan["plan_sha256"], plan["plan_sha256"])
            self.assertIn(
                "archive_retention_active",
                {item["code"] for item in waiting_plan["blockers"]},
            )
            waiting = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(waiting["state"], "archived_waiting_for_cleanup")
            self.assertTrue(waiting["idempotent"])
            waiting_updated_at = workspace._manifest(
                manifest["workspace_id"]
            )["workspace_cleanup_intent"]["updated_at"]
            waiting_replay = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(
                waiting_replay["state"], "archived_waiting_for_cleanup"
            )
            self.assertEqual(
                workspace._manifest(manifest["workspace_id"])[
                    "workspace_cleanup_intent"
                ]["updated_at"],
                waiting_updated_at,
            )
            blocked = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                waiting_plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(blocked["state"], "cleanup_blocked")
            self.assertTrue(self.git.writer.exists())
            self._mature_checkout_archive(str(archived["archive_id"]))
            refreshed = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(refreshed["eligible"])
            self.assertFalse(refreshed["archive_eligible"])
            self.assertTrue(refreshed["physical_cleanup_eligible"])
            self.assertEqual(
                refreshed["lifecycle_state"], "archived_ready_for_cleanup"
            )
            self.assertNotEqual(refreshed["plan_sha256"], plan["plan_sha256"])
            self.assertNotEqual(
                refreshed["plan_sha256"], waiting_plan["plan_sha256"]
            )
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError, "plan is stale"
            ):
                workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    plan["plan_sha256"],
                    "archive-and-remove-worktree",
                )
            result = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                refreshed["plan_sha256"],
                "archive-and-remove-worktree",
            )
            replay = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                refreshed["plan_sha256"],
                "archive-and-remove-worktree",
            )
        self.assertEqual(result["state"], "cleaned")
        self.assertEqual(replay["state"], "already_cleaned")
        self.assertTrue(replay["idempotent"])
        self.assertFalse(self.git.writer.exists())
        workspace_dir = self.state / manifest["workspace_id"]
        self.assertTrue((workspace_dir / "manifest.json").is_file())
        self.assertTrue((workspace_dir / "writer-receipt.json").is_file())
        self.assertTrue((workspace_dir / "cleanup-receipt.json").is_file())
        persisted = workspace._manifest(manifest["workspace_id"])
        receipt = persisted["workspace_cleanup_receipt"]
        self.assertTrue(workspace._valid_workspace_cleanup_receipt(receipt))
        self.assertTrue(receipt["historical_evidence_preserved"])
        self.assertFalse(receipt["workspace_state_deleted"])
        lifecycle_effects = receipt["lifecycle_effects"]
        self.assertEqual(
            lifecycle_effects["workspace_archive"]["status"], "succeeded"
        )
        self.assertEqual(
            lifecycle_effects["retention_converge"]["status"], "succeeded"
        )
        self.assertFalse(
            lifecycle_effects["workspace_archive"]["blind_retry_allowed"]
        )
        self.assertFalse(
            lifecycle_effects["retention_converge"]["blind_retry_allowed"]
        )
        for effect_kind in ("workspace_archive", "retention_converge"):
            reference = lifecycle_effects[effect_kind]
            self.assertTrue(Path(reference["plan_path"]).is_file())
            self.assertTrue(Path(reference["revalidation_path"]).is_file())
            self.assertTrue(Path(reference["receipt_path"]).is_file())
        archive = result["archive"]
        for item in archive["recovery_refs"]:
            self.assertEqual(
                run(self.git.repo, "git", "rev-parse", "--verify", f"{item['ref']}^{{commit}}"),
                item["target"],
            )


    def test_cleanup_reconciles_lost_archive_response_without_second_archive(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-state-archive-response-recovery"
        patches = [
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_state / "checkouts.sqlite3"),
            mock.patch.object(workspace.checkouts, "ARCHIVE_ROOT", checkout_state / "archives"),
            mock.patch.object(workspace.checkouts, "CHECKOUT_LOCK", checkout_state / "checkouts.lock"),
            mock.patch.object(workspace.checkouts.resources, "RESOURCE_DB", checkout_state / "resources.sqlite3"),
            mock.patch.object(workspace.checkouts.tasks, "TASK_DB", checkout_state / "tasks.sqlite3"),
            mock.patch.object(workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_capability"),
            mock.patch.object(workspace.checkouts.base, "_append_audit"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ]
        original_archive = workspace.checkouts.grabowski_checkout_archive
        archive_calls = 0

        def archive_then_raise(*args, **kwargs):
            nonlocal archive_calls
            archive_calls += 1
            original_archive(*args, **kwargs)
            raise RuntimeError("simulated lost archive response")

        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11]:
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            with mock.patch.object(
                workspace.checkouts,
                "grabowski_checkout_archive",
                side_effect=archive_then_raise,
            ):
                archived = workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    plan["plan_sha256"],
                    "archive-and-remove-worktree",
                )

            self.assertEqual(archive_calls, 1)
            self.assertEqual(archived["state"], "archived_waiting_for_cleanup")
            self._mature_checkout_archive(str(archived["archive_id"]))
            self.assertTrue(self.git.writer.exists())
            effect = archived["lifecycle_effect"]
            self.assertEqual(effect["status"], "succeeded")
            self.assertTrue(effect["execution_id"].endswith(":reconcile"))
            self.assertEqual(effect["supersedes"]["status"], "recovery_required")
            self.assertFalse(effect["supersedes"]["blind_retry_allowed"])
            self.assertTrue(Path(effect["supersedes"]["receipt_path"]).is_file())
            persisted = workspace._manifest(manifest["workspace_id"])
            intent = persisted["workspace_cleanup_intent"]
            self.assertEqual(intent["state"], "archived_ready")
            self.assertEqual(intent["archive_id"], archived["archive_id"])
            self.assertEqual(
                intent["lifecycle_effects"]["workspace_archive"]["receipt_sha256"],
                effect["receipt_sha256"],
            )
            refreshed = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(refreshed["eligible"])
            result = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                refreshed["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(archive_calls, 1)
            self.assertEqual(result["state"], "cleaned")
            self.assertFalse(self.git.writer.exists())
            persisted = workspace._manifest(manifest["workspace_id"])
            self.assertNotIn("workspace_cleanup_intent", persisted)
            receipt = persisted["workspace_cleanup_receipt"]
            self.assertEqual(
                receipt["lifecycle_effects"]["workspace_archive"]["receipt_sha256"],
                effect["receipt_sha256"],
            )
            self.assertEqual(receipt["archive_id"], result["archive"]["archive_id"])

    def test_cleanup_reconciles_post_commit_archive_audit_failure_and_clears_fence(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-state-archive-audit-recovery"
        patches = [
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_state / "checkouts.sqlite3"),
            mock.patch.object(workspace.checkouts, "ARCHIVE_ROOT", checkout_state / "archives"),
            mock.patch.object(workspace.checkouts, "CHECKOUT_LOCK", checkout_state / "checkouts.lock"),
            mock.patch.object(workspace.checkouts.resources, "RESOURCE_DB", checkout_state / "resources.sqlite3"),
            mock.patch.object(workspace.checkouts.tasks, "TASK_DB", checkout_state / "tasks.sqlite3"),
            mock.patch.object(workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_capability"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ]
        def fail_archive_audit(record: dict) -> None:
            if record.get("operation") == "checkout-archive":
                raise RuntimeError("simulated archive audit failure after durable archive")
        with (
            patches[0], patches[1], patches[2], patches[3], patches[4], patches[5],
            patches[6], patches[7], patches[8], patches[9], patches[10],
            mock.patch.object(workspace.checkouts.base, "_append_audit", side_effect=fail_archive_audit),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan([manifest["workspace_id"]])["plans"][0]
            archived = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"], plan["plan_sha256"], "archive-and-remove-worktree"
            )
            self.assertEqual(archived["state"], "archived_waiting_for_cleanup")
            self.assertTrue(self.git.writer.exists())
            self.assertEqual(workspace.checkouts._active_checkout_operation_uncertainties(), [])
            effect = archived["lifecycle_effect"]
            self.assertEqual(effect["status"], "succeeded")
            self.assertTrue(effect["execution_id"].endswith(":reconcile"))
            self.assertEqual(effect["supersedes"]["status"], "recovery_required")

    def test_cleanup_retention_unknown_requires_recovery_and_blocks_blind_retry(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-state-recovery"
        patches = [
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_state / "checkouts.sqlite3"),
            mock.patch.object(workspace.checkouts, "ARCHIVE_ROOT", checkout_state / "archives"),
            mock.patch.object(workspace.checkouts, "CHECKOUT_LOCK", checkout_state / "checkouts.lock"),
            mock.patch.object(workspace.checkouts.resources, "RESOURCE_DB", checkout_state / "resources.sqlite3"),
            mock.patch.object(workspace.checkouts.tasks, "TASK_DB", checkout_state / "tasks.sqlite3"),
            mock.patch.object(workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_capability"),
            mock.patch.object(workspace.checkouts.base, "_append_audit"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ]
        original_cleanup = workspace.checkouts.grabowski_checkout_cleanup
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11]:
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            archived = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(archived["state"], "archived_waiting_for_cleanup")
            self._mature_checkout_archive(str(archived["archive_id"]))
            refreshed = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(refreshed["eligible"])

            def fail_apply(*args, **kwargs):
                if kwargs.get("dry_run") is True:
                    return original_cleanup(*args, **kwargs)
                raise RuntimeError("simulated ambiguous checkout cleanup")

            with mock.patch.object(
                workspace.checkouts,
                "grabowski_checkout_cleanup",
                side_effect=fail_apply,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "simulated ambiguous checkout cleanup"
                ):
                    workspace.grabowski_agent_workspace_cleanup(
                        manifest["workspace_id"],
                        refreshed["plan_sha256"],
                        "archive-and-remove-worktree",
                    )

            persisted = workspace._manifest(manifest["workspace_id"])
            intent = persisted["workspace_cleanup_intent"]
            self.assertEqual(intent["state"], "recovery_required")
            retention_effect = intent["lifecycle_effects"]["retention_converge"]
            self.assertEqual(retention_effect["status"], "recovery_required")
            self.assertFalse(retention_effect["blind_retry_allowed"])
            self.assertTrue(Path(retention_effect["receipt_path"]).is_file())
            blocked_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertFalse(blocked_plan["eligible"])
            self.assertIn(
                "cleanup_recovery_required",
                {item["code"] for item in blocked_plan["blockers"]},
            )
            with mock.patch.object(
                workspace.checkouts, "grabowski_checkout_cleanup"
            ) as cleanup:
                blocked = workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    blocked_plan["plan_sha256"],
                    "archive-and-remove-worktree",
                )
            self.assertEqual(blocked["state"], "cleanup_blocked")
            cleanup.assert_not_called()

    def test_cleanup_reconciles_ambiguous_post_apply_without_second_mutation(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-state-post-apply-recovery"
        patches = [
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_state / "checkouts.sqlite3"),
            mock.patch.object(workspace.checkouts, "ARCHIVE_ROOT", checkout_state / "archives"),
            mock.patch.object(workspace.checkouts, "CHECKOUT_LOCK", checkout_state / "checkouts.lock"),
            mock.patch.object(workspace.checkouts.resources, "RESOURCE_DB", checkout_state / "resources.sqlite3"),
            mock.patch.object(workspace.checkouts.tasks, "TASK_DB", checkout_state / "tasks.sqlite3"),
            mock.patch.object(workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_capability"),
            mock.patch.object(workspace.checkouts.base, "_append_audit"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ]
        original_cleanup = workspace.checkouts.grabowski_checkout_cleanup
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11]:
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            archived = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(archived["state"], "archived_waiting_for_cleanup")
            self._mature_checkout_archive(str(archived["archive_id"]))
            refreshed = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(refreshed["eligible"])

            def apply_then_raise(*args, **kwargs):
                result = original_cleanup(*args, **kwargs)
                if kwargs.get("dry_run") is False:
                    raise RuntimeError("simulated lost checkout cleanup response")
                return result

            with mock.patch.object(
                workspace.checkouts,
                "grabowski_checkout_cleanup",
                side_effect=apply_then_raise,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "simulated lost checkout cleanup response"
                ):
                    workspace.grabowski_agent_workspace_cleanup(
                        manifest["workspace_id"],
                        refreshed["plan_sha256"],
                        "archive-and-remove-worktree",
                    )
            self.assertFalse(self.git.writer.exists())
            interrupted = workspace._manifest(manifest["workspace_id"])
            prior_effect = interrupted["workspace_cleanup_intent"][
                "lifecycle_effects"
            ]["retention_converge"]
            self.assertEqual(prior_effect["status"], "recovery_required")
            self.assertFalse(prior_effect["blind_retry_allowed"])

            with mock.patch.object(
                workspace.checkouts, "grabowski_checkout_cleanup"
            ) as cleanup:
                reconciled = workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    refreshed["plan_sha256"],
                    "archive-and-remove-worktree",
                )
            cleanup.assert_not_called()
            self.assertEqual(reconciled["state"], "cleanup_reconciled")
            resolved = reconciled["cleanup_receipt"]["lifecycle_effects"][
                "retention_converge"
            ]
            self.assertEqual(resolved["status"], "succeeded")
            self.assertEqual(
                resolved["supersedes"]["receipt_sha256"],
                prior_effect["receipt_sha256"],
            )
            self.assertEqual(
                resolved["supersedes"]["status"], "recovery_required"
            )
            self.assertNotEqual(
                resolved["execution_id"], prior_effect["execution_id"]
            )

    def test_cleanup_recovers_persisted_archive_fence_before_eligibility_gate(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-state-persisted-archive-recovery"
        patches = [
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_state / "checkouts.sqlite3"),
            mock.patch.object(workspace.checkouts, "ARCHIVE_ROOT", checkout_state / "archives"),
            mock.patch.object(workspace.checkouts, "CHECKOUT_LOCK", checkout_state / "checkouts.lock"),
            mock.patch.object(workspace.checkouts.resources, "RESOURCE_DB", checkout_state / "resources.sqlite3"),
            mock.patch.object(workspace.checkouts.tasks, "TASK_DB", checkout_state / "tasks.sqlite3"),
            mock.patch.object(workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_capability"),
            mock.patch.object(workspace.checkouts.base, "_append_audit"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ]
        original_archive = workspace.checkouts.grabowski_checkout_archive
        archive_calls = 0

        def archive_with_durable_failure(*args, **kwargs):
            nonlocal archive_calls
            archive_calls += 1
            return original_archive(*args, **kwargs)

        def fail_archive_audit(record: dict) -> None:
            if record.get("operation") == "checkout-archive":
                raise RuntimeError("simulated archive audit failure after durable archive")

        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11]:
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            with (
                mock.patch.object(
                    workspace.checkouts.base,
                    "_append_audit",
                    side_effect=fail_archive_audit,
                ),
                mock.patch.object(
                    workspace.checkouts,
                    "grabowski_checkout_archive",
                    side_effect=archive_with_durable_failure,
                ),
                mock.patch.object(
                    workspace,
                    "_workspace_archive_recovery_readback",
                    side_effect=workspace.AgentWorkspaceActionError(
                        "simulated interrupted archive recovery"
                    ),
                ),
            ):
                with self.assertRaisesRegex(
                    workspace.AgentWorkspaceActionError,
                    "simulated interrupted archive recovery",
                ):
                    workspace.grabowski_agent_workspace_cleanup(
                        manifest["workspace_id"],
                        plan["plan_sha256"],
                        "archive-and-remove-worktree",
                    )

            self.assertEqual(archive_calls, 1)
            interrupted = workspace._manifest(manifest["workspace_id"])
            prior_intent = interrupted["workspace_cleanup_intent"]
            self.assertEqual(prior_intent["state"], "recovery_required")
            prior_effect = prior_intent["lifecycle_effects"]["workspace_archive"]
            self.assertEqual(prior_effect["status"], "recovery_required")
            self.assertFalse(prior_effect["blind_retry_allowed"])

            blocked_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertFalse(blocked_plan["eligible"])
            self.assertEqual(
                blocked_plan["lifecycle_state"], "cleanup_recovery_required"
            )
            self.assertEqual(
                {item["code"] for item in blocked_plan["blockers"]},
                {"cleanup_recovery_required", "active_checkout_coordination"},
            )
            active_fences = workspace.checkouts._active_checkout_operation_uncertainties()
            self.assertEqual(len(active_fences), 1)
            fence = active_fences[0]
            coordination = blocked_plan["checkout"]["coordination"]
            self.assertEqual(
                {item["owner_id"] for item in coordination["resource_leases"]},
                {fence["lease_owner_id"]},
            )
            observed_coordination_keys = {
                item["resource_key"] for item in coordination["resource_leases"]
            }
            self.assertTrue(observed_coordination_keys)
            self.assertTrue(
                observed_coordination_keys.issubset(set(fence["resource_keys"]))
            )

            real_reconcile = workspace._workspace_reconcile_checkout_uncertainty

            def clear_fence_then_fail(**kwargs):
                result = real_reconcile(**kwargs)
                if (
                    kwargs.get("operation") == "archive"
                    and kwargs.get("release_operation_lease") is True
                ):
                    raise workspace.AgentWorkspaceActionError(
                        "simulated loss after persisted archive fence release"
                    )
                return result

            with (
                mock.patch.object(
                    workspace.checkouts, "grabowski_checkout_archive"
                ) as second_archive,
                mock.patch.object(
                    workspace,
                    "_workspace_reconcile_checkout_uncertainty",
                    side_effect=clear_fence_then_fail,
                ),
            ):
                with self.assertRaisesRegex(
                    workspace.AgentWorkspaceActionError,
                    "simulated loss after persisted archive fence release",
                ):
                    workspace.grabowski_agent_workspace_cleanup(
                        manifest["workspace_id"],
                        blocked_plan["plan_sha256"],
                        "archive-and-remove-worktree",
                    )
            second_archive.assert_not_called()
            self.assertEqual(archive_calls, 1)
            after_clear = workspace._manifest(manifest["workspace_id"])
            after_clear_intent = after_clear["workspace_cleanup_intent"]
            self.assertEqual(after_clear_intent["state"], "recovery_required")
            self.assertEqual(after_clear_intent["intent_id"], prior_intent["intent_id"])
            self.assertIsInstance(after_clear_intent.get("archive_id"), str)
            self.assertEqual(
                workspace.checkouts._active_checkout_operation_uncertainties(), []
            )

            durable_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertFalse(durable_plan["eligible"])
            self.assertEqual(
                {item["code"] for item in durable_plan["blockers"]},
                {"cleanup_recovery_required"},
            )

            # A hard process exit is not caught by the cleanup exception handler.
            # The same durable archive can therefore coexist with the older
            # `started` intent state after the fence was already reconciled.
            # Exact archive/checkout identity must still make this recoverable.
            after_clear_intent["state"] = "started"
            after_clear["workspace_cleanup_intent"] = after_clear_intent
            workspace._write_manifest(after_clear)
            durable_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertFalse(durable_plan["eligible"])
            self.assertEqual(
                durable_plan["lifecycle_state"], "cleanup_outcome_unknown"
            )
            self.assertEqual(
                {item["code"] for item in durable_plan["blockers"]},
                {"cleanup_outcome_unknown"},
            )
            with mock.patch.object(
                workspace.checkouts, "grabowski_checkout_archive"
            ) as third_archive:
                recovered = workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    durable_plan["plan_sha256"],
                    "archive-and-remove-worktree",
                )
            third_archive.assert_not_called()
            self.assertEqual(archive_calls, 1)
            self.assertIn(
                recovered["state"],
                {"archived_waiting_for_cleanup", "archived_ready_for_cleanup"},
            )
            resolved = recovered["lifecycle_effect"]
            self.assertEqual(resolved["status"], "succeeded")
            self.assertTrue(resolved["execution_id"].endswith(":reconcile"))
            self.assertEqual(
                resolved["supersedes"]["receipt_sha256"],
                prior_effect["receipt_sha256"],
            )
            self.assertEqual(
                resolved["supersedes"]["status"], "recovery_required"
            )
            persisted = workspace._manifest(manifest["workspace_id"])
            self.assertEqual(
                persisted["workspace_cleanup_intent"]["state"], "archived_ready"
            )

    def test_persisted_archive_recovery_fence_rejects_replaced_checkout_identity(self) -> None:
        current_physical_identity = {"physical_identity_sha256": "current-checkout"}
        archived_physical_identity = {"physical_identity_sha256": "archived-checkout"}
        plan = {
            "repository": "/tmp/repo",
            "writer_worktree": "/tmp/worktree",
            "checkout": {
                "checkout_key": "checkout-key",
                "head": "0123456789abcdef0123456789abcdef01234567",
                "branch": "feat/writer",
                "physical_identity": current_physical_identity,
            },
        }
        fence = {
            "checkout_key": "checkout-key",
            "operation": "archive",
            "owner_id": "workspace-owner",
            "operation_id": "archive-id",
            "evidence": {
                "archive_id": "archive-id",
                "checkout_key": "checkout-key",
                "owner_id": "workspace-owner",
                "repo": "/tmp/repo",
                "checkout_path": "/tmp/worktree",
                "expected_head": "0123456789abcdef0123456789abcdef01234567",
                "expected_branch": "feat/writer",
                "expected_physical_identity": archived_physical_identity,
            },
        }
        with mock.patch.object(
            workspace.checkouts,
            "_active_checkout_operation_uncertainties",
            return_value=[fence],
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError,
                "conflicting checkout uncertainty fence",
            ):
                workspace._workspace_persisted_archive_uncertainty_fence(
                    plan, owner="workspace-owner"
                )

            fence["evidence"]["expected_physical_identity"] = current_physical_identity
            self.assertIs(
                workspace._workspace_persisted_archive_uncertainty_fence(
                    plan, owner="workspace-owner"
                ),
                fence,
            )

    def test_archive_recovery_coordination_rejects_foreign_or_live_activity(self) -> None:
        fence = {
            "lease_owner_id": "checkout-op:archive-fence",
            "resource_keys": [
                "path:/tmp/worktree",
                "repo:/tmp/repo:branch:feat/writer",
            ],
        }
        plan = {
            "checkout": {
                "coordination": {
                    "resource_leases": [
                        {
                            "owner_id": "checkout-op:archive-fence",
                            "resource_key": "path:/tmp/worktree",
                        }
                    ],
                    "tasks": [],
                    "processes": [],
                }
            }
        }
        self.assertTrue(
            workspace._workspace_recovery_coordination_matches_fence(plan, fence)
        )

        plan["checkout"]["coordination"]["resource_leases"].append(
            {
                "owner_id": "foreign-owner",
                "resource_key": "path:/tmp/worktree/child",
            }
        )
        self.assertFalse(
            workspace._workspace_recovery_coordination_matches_fence(plan, fence)
        )
        plan["checkout"]["coordination"]["resource_leases"] = [
            {
                "owner_id": "checkout-op:archive-fence",
                "resource_key": "path:/tmp/worktree",
            }
        ]
        plan["checkout"]["coordination"]["tasks"] = [{"task_id": "foreign-task"}]
        self.assertFalse(
            workspace._workspace_recovery_coordination_matches_fence(plan, fence)
        )
        plan["checkout"]["coordination"]["tasks"] = []
        plan["checkout"]["coordination"]["processes"] = [{"pid": 12345}]
        self.assertFalse(
            workspace._workspace_recovery_coordination_matches_fence(plan, fence)
        )

    def test_cleanup_reconciles_post_commit_audit_failure_and_clears_fence(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-state-post-commit-audit-recovery"
        patches = [
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_state / "checkouts.sqlite3"),
            mock.patch.object(workspace.checkouts, "ARCHIVE_ROOT", checkout_state / "archives"),
            mock.patch.object(workspace.checkouts, "CHECKOUT_LOCK", checkout_state / "checkouts.lock"),
            mock.patch.object(workspace.checkouts.resources, "RESOURCE_DB", checkout_state / "resources.sqlite3"),
            mock.patch.object(workspace.checkouts.tasks, "TASK_DB", checkout_state / "tasks.sqlite3"),
            mock.patch.object(workspace.checkouts.operator, "_safe_environment", return_value=os.environ.copy()),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts.operator, "_require_operator_capability"),
            mock.patch.object(workspace.checkouts, "_processes_under", return_value=[]),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
        ]

        def fail_cleanup_audit(record: dict) -> None:
            if record.get("operation") == "checkout-cleanup-apply":
                raise RuntimeError("simulated cleanup audit failure after database commit")

        with (
            patches[0], patches[1], patches[2], patches[3], patches[4],
            patches[5], patches[6], patches[7], patches[8], patches[9], patches[10],
            mock.patch.object(
                workspace.checkouts.base,
                "_append_audit",
                side_effect=fail_cleanup_audit,
            ),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            archived = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
            self.assertEqual(archived["state"], "archived_waiting_for_cleanup")
            self._mature_checkout_archive(str(archived["archive_id"]))
            refreshed = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(refreshed["eligible"])

            with self.assertRaisesRegex(
                RuntimeError, "simulated cleanup audit failure after database commit"
            ):
                workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    refreshed["plan_sha256"],
                    "archive-and-remove-worktree",
                )

            self.assertFalse(self.git.writer.exists())
            fences = workspace.checkouts._active_checkout_operation_uncertainties()
            self.assertEqual(len(fences), 1)
            fence = fences[0]
            self.assertEqual(fence["operation"], "cleanup")
            with workspace.checkouts.resources._database() as connection:
                connection.execute(
                    "UPDATE leases SET expires_at_unix=? WHERE owner_id=?",
                    (int(time.time()) - 1, fence["lease_owner_id"]),
                )
                connection.commit()

            with mock.patch.object(
                workspace.checkouts, "grabowski_checkout_cleanup"
            ) as cleanup:
                reconciled = workspace.grabowski_agent_workspace_cleanup(
                    manifest["workspace_id"],
                    refreshed["plan_sha256"],
                    "archive-and-remove-worktree",
                )
            cleanup.assert_not_called()
            self.assertEqual(reconciled["state"], "cleanup_reconciled")
            self.assertEqual(
                workspace.checkouts._active_checkout_operation_uncertainties(), []
            )
            cleared = workspace.checkouts._load_checkout_operation_uncertainty(
                fence["fence_id"]
            )
            self.assertIsNotNone(cleared["cleared_at_unix"])
            self.assertEqual(cleared["clearance"]["outcome"], "confirmed_success")

    def test_cleanup_plan_blocks_invalid_close_receipt(self) -> None:
        manifest = self._closed_cleanup_manifest()
        manifest["close_receipt"]["closure_outcome"] = "tampered"
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
        plan = report["plans"][0]
        self.assertFalse(plan["closed"])
        self.assertFalse(plan["close_receipt_integrity"]["valid"])
        self.assertFalse(plan["eligible"])
        self.assertIn(
            "workspace_close_receipt_invalid",
            {item["code"] for item in plan["blockers"]},
        )

    def test_cleanup_plan_marks_closed_missing_worktree_already_absent(self) -> None:
        manifest = self._closed_cleanup_manifest()
        subprocess.run(
            ["git", "worktree", "remove", str(self.git.writer)],
            cwd=self.git.repo,
            check=True,
            stdout=subprocess.PIPE,
        )
        with mock.patch.object(workspace.operator, "_require_operator_capability"):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
        plan = report["plans"][0]
        self.assertTrue(plan["closed"])
        self.assertTrue(plan["already_absent"])
        self.assertFalse(plan["already_cleaned"])
        self.assertFalse(plan["eligible"])
        self.assertEqual(plan["blockers"], [])
        self.assertEqual(report["summary"]["already_absent_count"], 1)
        self.assertEqual(report["summary"]["blocked_count"], 0)

    def test_stale_plan_is_stable_and_reconcile_preserves_runtime_state(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        workspace._write_manifest(manifest)
        writer_receipt = self.state / manifest["workspace_id"] / "writer-receipt.json"
        writer_receipt_before = writer_receipt.read_bytes()

        def task_public(task_id: str | None) -> dict:
            if task_id is None:
                return {"task_id": None, "state": "not_started", "terminal": False}
            return {
                "task_id": task_id,
                "state": "completed",
                "terminal": True,
                "host": "heim-pc",
                "unit": "test.service",
            }

        task_cancel = mock.Mock()
        release_resources = mock.Mock()
        archive = mock.Mock()
        checkout_cleanup = mock.Mock()
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace, "_workspace_cleanup_task_public", side_effect=task_public),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace.resources, "release_resources", release_resources),
            mock.patch.object(workspace.tasks, "grabowski_task_cancel", task_cancel),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.checkouts, "grabowski_checkout_archive", archive),
            mock.patch.object(workspace.checkouts, "grabowski_checkout_cleanup", checkout_cleanup),
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            first = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            second = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            result = workspace.grabowski_agent_workspace_reconcile_stale(
                manifest["workspace_id"],
                first["plan_sha256"],
                "mark-stale-workspace-abandoned",
            )
            replay = workspace.grabowski_agent_workspace_reconcile_stale(
                manifest["workspace_id"],
                first["plan_sha256"],
                "mark-stale-workspace-abandoned",
            )

        self.assertEqual(first["plan_sha256"], second["plan_sha256"])
        self.assertTrue(first["stale_reconciliation"]["eligible"])
        self.assertEqual(result["state"], "legacy_workspace_reconciled")
        self.assertEqual(replay["state"], "already_closed")
        self.assertTrue(replay["idempotent"])
        receipt = result["close_receipt"]
        self.assertEqual(receipt["closure_outcome"], "abandoned_legacy_workspace")
        self.assertEqual(receipt["reconciliation_kind"], "legacy_absence")
        self.assertTrue(receipt["legacy_absence_reconciliation"])
        legacy_receipt = result["legacy_absence_receipt"]
        self.assertTrue(workspace._receipt_integrity(legacy_receipt))
        self.assertTrue(legacy_receipt["observed_worktree_absent"])
        self.assertEqual(
            legacy_receipt["receipt_sha256"],
            receipt["legacy_absence_receipt_sha256"],
        )
        self.assertFalse(receipt["task_mutation_performed"])
        self.assertFalse(receipt["resource_mutation_performed"])
        self.assertFalse(receipt["worktree_mutation_performed"])
        self.assertTrue(receipt["historical_evidence_preserved"])
        self.assertFalse(self.git.writer.exists())
        self.assertEqual(writer_receipt.read_bytes(), writer_receipt_before)
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertTrue(
            workspace._close_integrity_status(
                persisted, persisted["close_receipt"]
            )["valid"]
        )
        events = [
            json.loads(line)
            for line in workspace._event_log_path(manifest["workspace_id"])
            .read_text(encoding="utf-8")
            .splitlines()
            if line
        ]
        self.assertEqual(events[-1]["event_type"], "workspace_stale_reconciled")
        task_cancel.assert_not_called()
        release_resources.assert_not_called()
        archive.assert_not_called()
        checkout_cleanup.assert_not_called()

    def test_idle_tmux_session_does_not_establish_workspace_liveness(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        workspace._write_manifest(manifest)

        def task_public(task_id: str | None) -> dict:
            if task_id is None:
                return {"task_id": None, "state": "not_started", "terminal": False}
            return {"task_id": task_id, "state": "completed", "terminal": True}

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_workspace_cleanup_task_public", side_effect=task_public),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            report = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )
            plan = report["plans"][0]

        self.assertEqual(report["summary"]["operationally_live_count"], 0)
        self.assertEqual(
            report["summary"]["session_only_non_authoritative_count"], 1
        )
        self.assertTrue(plan["liveness"]["session_live"])
        self.assertFalse(plan["liveness"]["operationally_live"])
        self.assertTrue(plan["liveness"]["session_only_non_authoritative"])
        self.assertFalse(plan["stale_reconciliation"]["eligible"])
        blocker_codes = {
            item["code"] for item in plan["stale_reconciliation"]["blockers"]
        }
        self.assertIn("workspace_idle_tmux_cleanup_required", blocker_codes)
        self.assertNotIn("workspace_tmux_session_live", blocker_codes)
        transition = plan["stale_reconciliation"]["idle_tmux_transition"]
        self.assertFalse(transition["eligible"])
        self.assertEqual(transition["session_name"], manifest["session_name"])

    def test_stale_reconcile_remains_non_destructive_api(self) -> None:
        parameters = inspect.signature(
            workspace.grabowski_agent_workspace_reconcile_stale
        ).parameters
        self.assertNotIn("remove_idle_tmux_session", parameters)

    def test_tmux_exact_session_probe_uses_exact_target(self) -> None:
        with mock.patch.object(
            workspace,
            "_tmux_result",
            return_value={"returncode": 0, "stdout": "", "stderr": ""},
        ) as tmux:
            self.assertTrue(workspace._tmux_has_exact_session("gaw-bound-session"))

        tmux.assert_called_once_with(["has-session", "-t", "=gaw-bound-session"])

    def test_tmux_exact_session_identity_uses_exact_target(self) -> None:
        with mock.patch.object(
            workspace,
            "_tmux_result",
            return_value={
                "returncode": 0,
                "stdout": "$17\t1784737000\n",
                "stderr": "",
            },
        ) as tmux:
            result = workspace._tmux_exact_session_identity("gaw-bound-session")

        self.assertEqual(
            result, {"session_id": "$17", "session_created": 1784737000}
        )
        tmux.assert_called_once_with(
            [
                "display-message",
                "-p",
                "-t",
                "=gaw-bound-session",
                "#{session_id}\t#{session_created}",
            ]
        )

    def test_tmux_exact_session_identity_returns_none_when_exact_target_missing(self) -> None:
        with mock.patch.object(
            workspace,
            "_tmux_result",
            return_value={"returncode": 1, "stdout": "", "stderr": "missing"},
        ) as tmux:
            result = workspace._tmux_exact_session_identity("gaw-bound-session")

        self.assertIsNone(result)
        tmux.assert_called_once_with(
            [
                "display-message",
                "-p",
                "-t",
                "=gaw-bound-session",
                "#{session_id}\t#{session_created}",
            ]
        )

    def test_idle_tmux_transition_refuses_prefix_only_session_without_kill(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=False),
            mock.patch.object(workspace, "_tmux_result") as tmux,
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            transition = plan["stale_reconciliation"]["idle_tmux_transition"]
            self.assertFalse(transition["eligible"])
            self.assertFalse(transition["exact_session_live"])
            result = workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "remove-idle-tmux-and-mark-stale-workspace-abandoned",
            )

        self.assertEqual(result["state"], "idle_tmux_transition_blocked")
        tmux.assert_not_called()

    def test_idle_tmux_transition_removes_exact_session_and_reconciles_stale(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        session_live = True

        def has_session(session: str) -> bool:
            self.assertEqual(session, manifest["session_name"])
            return session_live

        def tmux_result(argv: list[str], *, timeout: int = 30) -> dict:
            nonlocal session_live
            self.assertEqual(argv, ["kill-session", "-t", "$1"])
            self.assertEqual(timeout, 30)
            session_live = False
            return {"returncode": 0, "stdout": "", "stderr": ""}

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", side_effect=has_session),
            mock.patch.object(workspace, "_tmux_has_exact_session", side_effect=has_session),
            mock.patch.object(
                workspace,
                "_tmux_exact_session_identity",
                side_effect=lambda session: (
                    {"session_id": "$1", "session_created": 1784000000}
                    if has_session(session)
                    else None
                ),
            ),
            mock.patch.object(workspace, "_tmux_result", side_effect=tmux_result) as tmux,
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            transition = plan["stale_reconciliation"]["idle_tmux_transition"]
            self.assertTrue(transition["eligible"])
            self.assertFalse(plan["stale_reconciliation"]["eligible"])
            result = workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "remove-idle-tmux-and-mark-stale-workspace-abandoned",
            )

        tmux.assert_called_once()
        self.assertEqual(result["state"], "stale_workspace_reconciled")
        self.assertTrue(result["tmux_removed"])
        self.assertTrue(result["tmux_mutation_performed"])
        transition_receipt = result["idle_tmux_transition_receipt"]
        self.assertTrue(transition_receipt["tmux_removed"])
        self.assertTrue(transition_receipt["tmux_mutation_performed"])
        self.assertFalse(transition_receipt["task_mutation_performed"])
        self.assertFalse(transition_receipt["resource_mutation_performed"])
        self.assertFalse(transition_receipt["worktree_mutation_performed"])
        receipt = result["close_receipt"]
        self.assertEqual(receipt["closure_outcome"], "abandoned_stale_workspace")
        self.assertFalse(receipt["tmux_removed"])
        self.assertTrue(self.git.writer.exists())
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertTrue(
            workspace._close_integrity_status(
                persisted, persisted["close_receipt"]
            )["valid"]
        )

    def test_idle_tmux_transition_recovers_after_receipt_before_manifest(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        session_live = True
        persist_attempts = 0
        original_persist = workspace._persist_idle_tmux_transition_manifest

        def has_session(session: str) -> bool:
            self.assertEqual(session, manifest["session_name"])
            return session_live

        def tmux_result(argv: list[str], *, timeout: int = 30) -> dict:
            nonlocal session_live
            self.assertEqual(
                argv, ["kill-session", "-t", "$1"]
            )
            self.assertEqual(timeout, 30)
            session_live = False
            return {"returncode": 0, "stdout": "", "stderr": ""}

        def persist(*args: object, **kwargs: object) -> None:
            nonlocal persist_attempts
            persist_attempts += 1
            if persist_attempts == 1:
                raise RuntimeError("simulated crash after transition receipt")
            original_persist(*args, **kwargs)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", side_effect=has_session),
            mock.patch.object(
                workspace, "_tmux_has_exact_session", side_effect=has_session
            ),
            mock.patch.object(
                workspace,
                "_tmux_exact_session_identity",
                side_effect=lambda session: (
                    {"session_id": "$1", "session_created": 1784000000}
                    if has_session(session)
                    else None
                ),
            ),
            mock.patch.object(
                workspace, "_tmux_result", side_effect=tmux_result
            ) as tmux,
            mock.patch.object(
                workspace,
                "_persist_idle_tmux_transition_manifest",
                side_effect=persist,
            ),
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            with self.assertRaisesRegex(
                RuntimeError, "simulated crash after transition receipt"
            ):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"],
                    plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )
            receipt = workspace._verified_idle_tmux_transition_receipt(
                manifest["workspace_id"]
            )
            self.assertIsNotNone(receipt)
            persisted_after_crash = workspace._manifest(manifest["workspace_id"])
            self.assertNotIn(
                "idle_tmux_transition_receipt", persisted_after_crash
            )
            recovery_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertNotEqual(recovery_plan["plan_sha256"], plan["plan_sha256"])
            result = workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                manifest["workspace_id"],
                recovery_plan["plan_sha256"],
                "remove-idle-tmux-and-mark-stale-workspace-abandoned",
            )

        tmux.assert_called_once()
        self.assertEqual(result["state"], "stale_workspace_reconciled")
        self.assertEqual(result["source_plan_sha256"], plan["plan_sha256"])
        self.assertTrue(result["tmux_removed"])
        self.assertTrue(result["tmux_mutation_performed"])
        self.assertFalse(result["tmux_mutation_performed_this_call"])
        self.assertFalse(result["recovered_after_ambiguous_effect"])
        self.assertEqual(
            result["idle_tmux_transition_receipt"]["receipt_sha256"],
            receipt["receipt_sha256"],
        )
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(
            persisted["idle_tmux_transition_receipt"]["receipt_sha256"],
            receipt["receipt_sha256"],
        )
        self.assertTrue(
            workspace._close_integrity_status(
                persisted, persisted["close_receipt"]
            )["valid"]
        )

    def test_idle_tmux_transition_recovers_after_kill_before_receipt(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        session_live = True
        publish_attempts = 0
        original_publish = workspace._publish_idle_tmux_transition_receipt

        def has_session(session: str) -> bool:
            self.assertEqual(session, manifest["session_name"])
            return session_live

        def tmux_result(argv: list[str], *, timeout: int = 30) -> dict:
            nonlocal session_live
            self.assertEqual(
                argv, ["kill-session", "-t", "$1"]
            )
            self.assertEqual(timeout, 30)
            session_live = False
            return {"returncode": 0, "stdout": "", "stderr": ""}

        def publish(*args: object, **kwargs: object) -> dict:
            nonlocal publish_attempts
            publish_attempts += 1
            if publish_attempts == 1:
                raise RuntimeError("simulated crash after tmux removal")
            return original_publish(*args, **kwargs)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", side_effect=has_session),
            mock.patch.object(
                workspace, "_tmux_has_exact_session", side_effect=has_session
            ),
            mock.patch.object(
                workspace,
                "_tmux_exact_session_identity",
                side_effect=lambda session: (
                    {"session_id": "$1", "session_created": 1784000000}
                    if has_session(session)
                    else None
                ),
            ),
            mock.patch.object(
                workspace, "_tmux_result", side_effect=tmux_result
            ) as tmux,
            mock.patch.object(
                workspace, "_publish_idle_tmux_transition_receipt", side_effect=publish
            ),
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            with self.assertRaisesRegex(
                RuntimeError, "simulated crash after tmux removal"
            ):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"],
                    plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )
            self.assertFalse(session_live)
            intent = workspace._verified_idle_tmux_transition_intent(
                manifest["workspace_id"]
            )
            self.assertIsNotNone(intent)
            self.assertEqual(intent["source_plan_sha256"], plan["plan_sha256"])
            recovery_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertNotEqual(recovery_plan["plan_sha256"], plan["plan_sha256"])
            result = workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                manifest["workspace_id"],
                recovery_plan["plan_sha256"],
                "remove-idle-tmux-and-mark-stale-workspace-abandoned",
            )

        tmux.assert_called_once()
        self.assertEqual(result["state"], "stale_workspace_reconciled")
        self.assertEqual(result["source_plan_sha256"], plan["plan_sha256"])
        self.assertTrue(result["tmux_removed"])
        self.assertFalse(result["tmux_mutation_performed"])
        self.assertFalse(result["tmux_mutation_performed_this_call"])
        self.assertTrue(result["recovered_after_ambiguous_effect"])
        transition_receipt = result["idle_tmux_transition_receipt"]
        self.assertTrue(transition_receipt["recovered_after_ambiguous_effect"])
        self.assertFalse(transition_receipt["tmux_mutation_performed"])
        self.assertEqual(
            transition_receipt["source_intent_sha256"], intent["intent_sha256"]
        )
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertTrue(
            workspace._close_integrity_status(persisted, persisted["close_receipt"])[
                "valid"
            ]
        )

    def test_idle_tmux_transition_retry_kills_only_same_session_lifetime(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        identity = {"session_id": "$41", "session_created": 1784050100}
        session_live = True
        kill_attempts = 0

        def has_session(session: str) -> bool:
            self.assertEqual(session, manifest["session_name"])
            return session_live

        def session_identity(session: str) -> dict | None:
            self.assertEqual(session, manifest["session_name"])
            return identity if session_live else None

        def tmux_result(argv: list[str], *, timeout: int = 30) -> dict:
            nonlocal session_live, kill_attempts
            self.assertEqual(argv, ["kill-session", "-t", identity["session_id"]])
            self.assertEqual(timeout, 30)
            kill_attempts += 1
            if kill_attempts == 1:
                raise RuntimeError("simulated crash after intent before tmux effect")
            session_live = False
            return {"returncode": 0, "stdout": "", "stderr": ""}

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", side_effect=has_session),
            mock.patch.object(workspace, "_tmux_has_exact_session", side_effect=has_session),
            mock.patch.object(workspace, "_tmux_exact_session_identity", side_effect=session_identity),
            mock.patch.object(workspace, "_tmux_result", side_effect=tmux_result) as tmux,
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan([manifest["workspace_id"]])["plans"][0]
            with self.assertRaisesRegex(RuntimeError, "simulated crash after intent"):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"], plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )
            intent = workspace._verified_idle_tmux_transition_intent(manifest["workspace_id"])
            self.assertEqual(intent["session_identity"], identity)
            original_cleanup_plan_data = workspace._workspace_cleanup_plan_data

            def drifted_plan_data(current_manifest: dict, **kwargs: object) -> dict:
                current_plan = original_cleanup_plan_data(current_manifest, **kwargs)
                body = dict(current_plan)
                body.pop("plan_sha256")
                body["test_benign_plan_drift"] = True
                return {**body, "plan_sha256": workspace._sha256_json(body)}

            with mock.patch.object(
                workspace, "_workspace_cleanup_plan_data", side_effect=drifted_plan_data
            ):
                recovery_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                    [manifest["workspace_id"]]
                )["plans"][0]
                self.assertNotEqual(
                    recovery_plan["plan_sha256"], plan["plan_sha256"]
                )
                result = workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"], recovery_plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )

        self.assertEqual(tmux.call_count, 2)
        self.assertEqual(result["state"], "stale_workspace_reconciled")
        self.assertTrue(result["tmux_mutation_performed_this_call"])
        self.assertTrue(result["recovered_after_ambiguous_effect"])
        self.assertEqual(result["idle_tmux_transition_receipt"]["session_identity"], identity)

    def test_idle_tmux_transition_retry_refuses_same_lifetime_when_plan_is_no_longer_idle_eligible(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        identity = {"session_id": "$45", "session_created": 1784050150}
        resources_live = False

        def read_resource_leases() -> list[dict[str, object]]:
            return (
                [{
                    "resource_key": "path:/new-live-resource",
                    "owner_id": manifest["resources"]["owner_id"],
                    "expires_at_unix": 1784051000,
                }]
                if resources_live
                else []
            )

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.checkouts, "_read_resource_leases", side_effect=read_resource_leases),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_tmux_exact_session_identity", return_value=identity),
            mock.patch.object(workspace, "_tmux_result") as tmux,
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(
                plan["stale_reconciliation"]["idle_tmux_transition"]["eligible"]
            )
            workspace._prepare_idle_tmux_transition_intent(
                manifest["workspace_id"],
                source_plan_sha256=plan["plan_sha256"],
                session_name=manifest["session_name"],
                session_identity=identity,
            )
            resources_live = True
            recovery_plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertNotEqual(recovery_plan["plan_sha256"], plan["plan_sha256"])
            self.assertFalse(
                recovery_plan["stale_reconciliation"]["idle_tmux_transition"]["eligible"]
            )
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError,
                "no longer eligible under current workspace liveness",
            ):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"],
                    recovery_plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )

        tmux.assert_not_called()

    def test_idle_tmux_transition_refuses_recreated_same_name_session_without_kill(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        original = {"session_id": "$51", "session_created": 1784050200}
        recreated = {"session_id": "$52", "session_created": 1784050300}
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_tmux_exact_session_identity", return_value=recreated),
            mock.patch.object(workspace, "_tmux_result") as tmux,
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan([manifest["workspace_id"]])["plans"][0]
            workspace._prepare_idle_tmux_transition_intent(
                manifest["workspace_id"], source_plan_sha256=plan["plan_sha256"],
                session_name=manifest["session_name"], session_identity=original,
            )
            with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "recreated same-name session"):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"], plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )
        tmux.assert_not_called()

    def test_idle_tmux_transition_legacy_intent_refuses_live_session_without_kill(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_tmux_exact_session_identity", return_value={"session_id": "$61", "session_created": 1784050400}),
            mock.patch.object(workspace, "_tmux_result") as tmux,
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan([manifest["workspace_id"]])["plans"][0]
            body = {
                "schema_version": 1, "kind": "grabowski_agent_workspace_idle_tmux_transition_intent",
                "workspace_id": manifest["workspace_id"], "source_plan_sha256": plan["plan_sha256"],
                "session_name": manifest["session_name"], "prepared_at": "2026-07-22T10:00:00+00:00",
                "mutation_performed": False, "historical_evidence_preserved": True,
            }
            workspace._atomic_json(
                workspace._idle_tmux_transition_intent_path(manifest["workspace_id"]),
                {**body, "intent_sha256": workspace._sha256_json(body)},
            )
            with self.assertRaisesRegex(workspace.AgentWorkspaceActionError, "legacy idle tmux transition intent"):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"], plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )
        tmux.assert_not_called()

    def test_idle_tmux_transition_refuses_other_stale_blockers_without_kill(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        live_lease = {
            "resource_key": "path:/live",
            "owner_id": manifest["resources"]["owner_id"],
            "expires_at_unix": 1784051000,
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                return_value=[live_lease],
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_tmux_result") as tmux,
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertFalse(
                plan["stale_reconciliation"]["idle_tmux_transition"]["eligible"]
            )
            result = workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "remove-idle-tmux-and-mark-stale-workspace-abandoned",
            )
        self.assertEqual(result["state"], "idle_tmux_transition_blocked")
        tmux.assert_not_called()

    def test_idle_tmux_transition_rechecks_full_plan_after_session_removal(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        session_live = True
        resource_observations = iter(
            [
                [],
                [],
                [],
                [{"resource_key": "path:/new-live-resource", "owner_id": manifest["resources"]["owner_id"], "expires_at_unix": 1784051000}],
            ]
        )

        def has_session(session: str) -> bool:
            self.assertEqual(session, manifest["session_name"])
            return session_live

        def tmux_result(argv: list[str], *, timeout: int = 30) -> dict:
            nonlocal session_live
            self.assertEqual(argv, ["kill-session", "-t", "$1"])
            self.assertEqual(timeout, 30)
            session_live = False
            return {"returncode": 0, "stdout": "", "stderr": ""}

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                side_effect=lambda: next(resource_observations),
            ),
            mock.patch.object(workspace, "_tmux_has_session", side_effect=has_session),
            mock.patch.object(workspace, "_tmux_has_exact_session", side_effect=has_session),
            mock.patch.object(
                workspace,
                "_tmux_exact_session_identity",
                side_effect=lambda session: (
                    {"session_id": "$1", "session_created": 1784000000}
                    if has_session(session)
                    else None
                ),
            ),
            mock.patch.object(workspace, "_tmux_result", side_effect=tmux_result),
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(
                plan["stale_reconciliation"]["idle_tmux_transition"]["eligible"]
            )
            result = workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "remove-idle-tmux-and-mark-stale-workspace-abandoned",
            )

        self.assertEqual(
            result["state"], "idle_tmux_removed_stale_reconciliation_blocked"
        )
        self.assertTrue(result["tmux_removed"])
        self.assertIn(
            "workspace_resources_live",
            {
                blocker["code"]
                for blocker in result["plan"]["stale_reconciliation"]["blockers"]
            },
        )
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertIsNone(persisted.get("close_receipt"))

    def test_idle_tmux_transition_rechecks_plan_immediately_before_kill(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        resource_observations = iter(
            [
                [],
                [],
                [{"resource_key": "path:/new-live-resource", "owner_id": manifest["resources"]["owner_id"], "expires_at_unix": 1784051000}],
            ]
        )

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                side_effect=lambda: next(resource_observations),
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_tmux_result") as tmux,
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            self.assertTrue(
                plan["stale_reconciliation"]["idle_tmux_transition"]["eligible"]
            )
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "plan changed before idle tmux removal",
            ):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"],
                    plan["plan_sha256"],
                    "remove-idle-tmux-and-mark-stale-workspace-abandoned",
                )

        tmux.assert_not_called()
        persisted = workspace._manifest(manifest["workspace_id"])
        self.assertIsNone(persisted.get("close_receipt"))

    def test_idle_tmux_transition_requires_distinct_typed_confirmation(self) -> None:
        manifest = self.manifest()
        workspace._write_manifest(manifest)
        with mock.patch.object(workspace.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceError,
                "remove-idle-tmux-and-mark-stale-workspace-abandoned",
            ):
                workspace.grabowski_agent_workspace_reconcile_idle_tmux(
                    manifest["workspace_id"],
                    "a" * 64,
                    "mark-stale-workspace-abandoned",
                )

    def test_interrupted_task_requires_reconciliation_without_claiming_liveness(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        workspace._write_manifest(manifest)

        def task_public(task_id: str | None) -> dict:
            if task_id is None:
                return {"task_id": None, "state": "not_started", "terminal": False}
            return {"task_id": task_id, "state": "interrupted", "terminal": False}

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_workspace_cleanup_task_public", side_effect=task_public),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]

        liveness = plan["liveness"]
        self.assertEqual(liveness["nonterminal_roles"], ["writer"])
        self.assertEqual(liveness["execution_live_roles"], [])
        self.assertEqual(liveness["recovery_attention_roles"], ["writer"])
        self.assertFalse(liveness["operationally_live"])
        self.assertTrue(liveness["session_only_non_authoritative"])
        self.assertFalse(plan["stale_reconciliation"]["eligible"])
        blocker_codes = {
            item["code"] for item in plan["stale_reconciliation"]["blockers"]
        }
        self.assertIn("workspace_tasks_require_reconciliation", blocker_codes)
        self.assertNotIn("workspace_tasks_nonterminal", blocker_codes)
        self.assertNotIn("workspace_tmux_session_live", blocker_codes)

    def test_live_tmux_session_remains_blocking_with_nonterminal_task(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        workspace._write_manifest(manifest)

        def task_public(task_id: str | None) -> dict:
            if task_id is None:
                return {"task_id": None, "state": "not_started", "terminal": False}
            return {"task_id": task_id, "state": "running", "terminal": False}

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace, "_workspace_cleanup_task_public", side_effect=task_public),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
            mock.patch.object(workspace, "_tmux_has_exact_session", return_value=True),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]

        self.assertTrue(plan["liveness"]["operationally_live"])
        self.assertFalse(plan["liveness"]["session_only_non_authoritative"])
        self.assertFalse(plan["stale_reconciliation"]["eligible"])
        blocker_codes = {item["code"] for item in plan["stale_reconciliation"]["blockers"]}
        self.assertIn("workspace_tasks_nonterminal", blocker_codes)
        self.assertIn("workspace_tmux_session_live", blocker_codes)

    def test_versioned_missing_workspace_uses_stale_not_legacy_outcome(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        identity_body = {
            "schema_version": 1,
            "runtime_release": "release-v2",
            "runtime_repo_head": self.git.base,
        }
        manifest["runtime_identity"] = {
            **identity_body,
            "identity_sha256": workspace._sha256_json(identity_body),
        }
        workspace._write_manifest(manifest)
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace,
                "_workspace_cleanup_task_public",
                side_effect=lambda task_id: (
                    {"task_id": None, "state": "not_started", "terminal": False}
                    if task_id is None
                    else {"task_id": task_id, "state": "completed", "terminal": True}
                ),
            ),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace.base, "_append_audit"),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            result = workspace.grabowski_agent_workspace_reconcile_stale(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "mark-stale-workspace-abandoned",
            )
        self.assertEqual(plan["stale_reconciliation"]["reconciliation_kind"], "stale_abandonment")
        self.assertEqual(result["state"], "stale_workspace_reconciled")
        self.assertEqual(result["close_receipt"]["closure_outcome"], "abandoned_stale_workspace")
        self.assertIsNone(result["legacy_absence_receipt"])

    def test_legacy_close_integrity_requires_bound_absence_receipt(self) -> None:
        manifest = self.manifest(with_writer=False)
        legacy_body = {
            "schema_version": 1,
            "workspace_id": manifest["workspace_id"],
            "writer_worktree": manifest["writer_worktree"],
            "writer_branch": manifest["writer_branch"],
            "observed_worktree_absent": True,
        }
        legacy = {**legacy_body, "receipt_sha256": workspace._sha256_json(legacy_body)}
        workspace._atomic_json(
            self.state / manifest["workspace_id"] / "legacy-absence-receipt.json", legacy
        )
        close_body = {
            "schema_version": 1,
            "state": "complete",
            "workspace_id": manifest["workspace_id"],
            "resources_released": True,
            "closure_outcome": "abandoned_legacy_workspace",
            "legacy_absence_receipt_sha256": "0" * 64,
        }
        close = {**close_body, "receipt_sha256": workspace._sha256_json(close_body)}
        workspace._atomic_json(
            self.state / manifest["workspace_id"] / "close-receipt.json", close
        )
        manifest["close_receipt"] = close
        workspace._write_manifest(manifest)
        status = workspace._close_integrity_status(manifest, close)
        self.assertFalse(status["valid"])
        self.assertFalse(status["legacy_absence_receipt"]["matches_close_receipt"])

    def test_stale_reconciliation_blocks_live_resources(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        live_lease = {
            "resource_key": "path:/live",
            "owner_id": manifest["resources"]["owner_id"],
            "expires_at_unix": 1784051000,
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_read_resource_leases",
                return_value=[live_lease],
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        stale = plan["stale_reconciliation"]
        self.assertFalse(stale["eligible"])
        self.assertIn(
            "workspace_resources_live",
            {item["code"] for item in stale["blockers"]},
        )

    def test_stale_reconciliation_blocks_shared_open_worktree_reference(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        shared = dict(manifest)
        shared["workspace_id"] = "gaw-shared-stale-workspace-0001"
        shared_dir = self.state / shared["workspace_id"]
        shared_dir.mkdir()
        workspace._atomic_json(shared_dir / "manifest.json", shared)
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        stale = plan["stale_reconciliation"]
        self.assertFalse(stale["eligible"])
        blocker = next(
            item
            for item in stale["blockers"]
            if item["code"] == "shared_worktree_open_reference"
        )
        self.assertEqual(blocker["workspace_ids"], [shared["workspace_id"]])


    def test_cleanup_owner_continues_workspace_identity_and_is_not_caller_controlled(self) -> None:
        manifest = self._closed_cleanup_manifest()
        observed: dict[str, str] = {}

        def coordination(*args, **kwargs):
            del args
            observed["owner_id"] = kwargs["owner_id"]
            return {"blocking": False, "blocking_counts": {}}

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                side_effect=coordination,
            ),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        expected = manifest["resources"]["owner_id"]
        self.assertEqual(plan["owner_id"], expected)
        self.assertEqual(observed["owner_id"], expected)

    def test_cleanup_plan_blocks_incomplete_workspace_reference_inventory(self) -> None:
        manifest = self._closed_cleanup_manifest()
        broken_id = "gaw-broken-workspace-reference-0001"
        broken_dir = self.state / broken_id
        broken_dir.mkdir()
        (broken_dir / "manifest.json").write_text("{broken", encoding="utf-8")
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertFalse(plan["eligible"])
        self.assertIn(
            "workspace_reference_inventory_incomplete",
            {item["code"] for item in plan["blockers"]},
        )
        self.assertIn(
            "workspace_reference_inventory_incomplete",
            {
                item["code"]
                for item in plan["stale_reconciliation"]["blockers"]
            },
        )
        self.assertEqual(
            plan["workspace_reference_scan_errors"][0]["workspace_id"],
            broken_id,
        )

    def test_cleanup_receipt_requires_file_manifest_identity(self) -> None:
        manifest = self._closed_cleanup_manifest()
        receipt = signed_receipt(
            {
                "schema_version": 1,
                "workspace_id": manifest["workspace_id"],
                "source_plan_sha256": "a" * 64,
                "writer_worktree": manifest["writer_worktree"],
                "writer_branch": manifest["writer_branch"],
                "archive_id": "20260101T000000Z-000000000000",
                "checkout_cleanup_plan_id": "plan-1",
                "checkout_cleanup_plan_sha256": "b" * 64,
                "applied_at_unix": 1,
                "historical_evidence_preserved": True,
                "workspace_state_deleted": False,
                "reconciled_after_missing_worktree": False,
            }
        )
        manifest["workspace_cleanup_receipt"] = receipt
        workspace._write_manifest(manifest)
        stored = dict(receipt)
        stored["archive_id"] = "20260101T000000Z-111111111111"
        workspace._atomic_json(
            self.state / manifest["workspace_id"] / "cleanup-receipt.json",
            stored,
        )
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False, "blocking_counts": {}},
            ),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertFalse(plan["cleanup_receipt_integrity"]["valid"])
        self.assertIn(
            "cleanup_receipt_invalid",
            {item["code"] for item in plan["blockers"]},
        )

    def test_stale_reconciliation_blocks_orphan_close_receipt(self) -> None:
        manifest = self.manifest(with_writer=False)
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        orphan = signed_receipt(
            {
                "schema_version": 1,
                "state": "complete",
                "workspace_id": manifest["workspace_id"],
                "resources_released": True,
            }
        )
        workspace._atomic_json(
            self.state / manifest["workspace_id"] / "close-receipt.json",
            orphan,
        )
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        self.assertIn(
            "workspace_close_outcome_unknown",
            {item["code"] for item in plan["blockers"]},
        )
        self.assertIn(
            "workspace_close_outcome_unknown",
            {
                item["code"]
                for item in plan["stale_reconciliation"]["blockers"]
            },
        )

    def test_dirty_workspace_still_checks_active_coordination(self) -> None:
        manifest = self.manifest()
        manifest["created_at"] = "2026-01-01T00:00:00+00:00"
        manifest["tasks"] = {"writer": None, "tests": None, "review": None}
        workspace._write_manifest(manifest)
        (self.git.writer / "src" / "app.py").write_text(
            "dirty = True\n", encoding="utf-8"
        )
        coordination = {
            "resource_leases": [],
            "tasks": [],
            "processes": [{"pid": 4242, "cwd": str(self.git.writer)}],
            "blocking": True,
            "blocking_counts": {
                "resource_leases": 0,
                "tasks": 0,
                "processes": 1,
            },
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.resources, "list_resources", return_value=[]),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(
                workspace.checkouts,
                "_linked_checkout_coordination",
                return_value=coordination,
            ) as check_coordination,
            mock.patch.object(workspace, "_now", return_value=1784050000),
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
        check_coordination.assert_called_once()
        stale_codes = {
            item["code"] for item in plan["stale_reconciliation"]["blockers"]
        }
        self.assertIn("stale_workspace_dirty_checkout", stale_codes)
        self.assertIn("stale_workspace_checkout_coordination_active", stale_codes)

    def test_cleanup_reconciles_exact_archive_after_checkout_removal(self) -> None:
        manifest = self._closed_cleanup_manifest()
        checkout_state = self.root / "checkout-reconcile-state"
        patches = [
            mock.patch.object(
                workspace.checkouts,
                "CHECKOUT_DB",
                checkout_state / "checkouts.sqlite3",
            ),
            mock.patch.object(
                workspace.checkouts,
                "ARCHIVE_ROOT",
                checkout_state / "archives",
            ),
            mock.patch.object(
                workspace.checkouts,
                "CHECKOUT_LOCK",
                checkout_state / "checkouts.lock",
            ),
            mock.patch.object(
                workspace.checkouts.resources,
                "RESOURCE_DB",
                checkout_state / "resources.sqlite3",
            ),
            mock.patch.object(
                workspace.checkouts.tasks,
                "TASK_DB",
                checkout_state / "tasks.sqlite3",
            ),
            mock.patch.object(
                workspace.checkouts.operator,
                "_safe_environment",
                return_value=os.environ.copy(),
            ),
            mock.patch.object(
                workspace.checkouts.operator, "_require_operator_mutation"
            ),
            mock.patch.object(
                workspace.checkouts.operator, "_require_operator_capability"
            ),
            mock.patch.object(workspace.checkouts.base, "_append_audit"),
            mock.patch.object(
                workspace.checkouts, "_processes_under", return_value=[]
            ),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(workspace.base, "_append_audit"),
        ]
        with (
            patches[0],
            patches[1],
            patches[2],
            patches[3],
            patches[4],
            patches[5],
            patches[6],
            patches[7],
            patches[8],
            patches[9],
            patches[10],
            patches[11],
            patches[12],
        ):
            plan = workspace.grabowski_agent_workspace_cleanup_plan(
                [manifest["workspace_id"]]
            )["plans"][0]
            owner = workspace._workspace_cleanup_owner(manifest["workspace_id"])
            archived = workspace.checkouts.grabowski_checkout_archive(
                repo=plan["repository"],
                checkout_path=plan["writer_worktree"],
                owner_id=owner,
                purpose="crash reconciliation proof",
                retention_until_unix=workspace._now() + 3600,
                expected_head=plan["checkout"]["head"],
                expected_branch=plan["checkout"]["branch"],
            )
            archive = archived["archive"]
            self._mature_checkout_archive(str(archive["archive_id"]))
            dry_run = workspace.checkouts.grabowski_checkout_cleanup(
                repo=plan["repository"],
                checkout_path=plan["writer_worktree"],
                owner_id=owner,
                dry_run=True,
                archive_id=archive["archive_id"],
                expected_head=plan["checkout"]["head"],
                expected_branch=plan["checkout"]["branch"],
            )
            workspace.checkouts.grabowski_checkout_cleanup(
                repo=plan["repository"],
                checkout_path=plan["writer_worktree"],
                owner_id=owner,
                dry_run=False,
                archive_id=archive["archive_id"],
                plan_id=dry_run["dry_run_record"]["plan_id"],
                expected_plan_sha256=dry_run["plan"]["plan_sha256"],
                confirmation="remove-linked-checkout",
            )
            current = workspace._manifest(manifest["workspace_id"])
            current["workspace_cleanup_intent"] = {
                "schema_version": 1,
                "intent_id": "crash-reconcile-proof",
                "state": "started",
                "source_plan_sha256": plan["plan_sha256"],
                "owner_id": owner,
                "writer_worktree": plan["writer_worktree"],
                "writer_branch": plan["checkout"]["branch"],
                "writer_head": plan["checkout"]["head"],
                "archive_id": archive["archive_id"],
                "started_at": "2026-01-01T00:00:00+00:00",
            }
            workspace._write_manifest(current)
            result = workspace.grabowski_agent_workspace_cleanup(
                manifest["workspace_id"],
                plan["plan_sha256"],
                "archive-and-remove-worktree",
            )
        self.assertEqual(result["state"], "cleanup_reconciled")
        self.assertTrue(
            result["cleanup_receipt"]["reconciled_after_missing_worktree"]
        )
        retention_effect = result["cleanup_receipt"]["lifecycle_effects"][
            "retention_converge"
        ]
        self.assertEqual(retention_effect["status"], "succeeded")
        self.assertFalse(retention_effect["blind_retry_allowed"])
        self.assertTrue(retention_effect["execution_id"].endswith(":reconcile"))
        self.assertFalse(self.git.writer.exists())

    def test_cleanup_finalize_rejects_archive_owner_mismatch(self) -> None:
        manifest = self.manifest(with_writer=False)
        expected_hash = "a" * 64
        owner = workspace._workspace_cleanup_owner(manifest["workspace_id"])
        manifest["workspace_cleanup_intent"] = {
            "state": "started",
            "source_plan_sha256": expected_hash,
            "owner_id": owner,
            "writer_worktree": manifest["writer_worktree"],
            "writer_branch": manifest["writer_branch"],
            "writer_head": self.git.base,
            "archive_id": "20260101T000000Z-000000000000",
        }
        archive = {
            "archive_id": manifest["workspace_cleanup_intent"]["archive_id"],
            "checkout_path": manifest["writer_worktree"],
            "head": self.git.base,
            "branch": manifest["writer_branch"],
            "owner_id": "foreign-owner",
            "cleaned_at_unix": 1,
            "cleanup_plan_id": "plan-1",
        }
        with mock.patch.object(
            workspace.checkouts, "_load_archive", return_value=archive
        ):
            result = workspace._workspace_cleanup_finalize_missing(
                manifest, expected_hash, owner
            )
        self.assertIsNone(result)

    def test_legacy_absence_receipt_requires_full_no_mutation_contract(self) -> None:
        manifest = {
            "workspace_id": "gaw-legacy-receipt-contract-00000001",
            "repository": "/repo",
            "writer_worktree": "/repo-worktree",
            "writer_branch": "legacy-branch",
            "created_at": "2026-07-15T10:00:00+00:00",
        }
        body = {
            "schema_version": 1,
            "workspace_id": manifest["workspace_id"],
            "source_plan_sha256": "a" * 64,
            "repository": manifest["repository"],
            "writer_worktree": manifest["writer_worktree"],
            "writer_branch": manifest["writer_branch"],
            "workspace_created_at": manifest["created_at"],
            "observed_worktree_absent": True,
            "liveness_sha256": "b" * 64,
            "workspace_reference_inventory_sha256": "c" * 64,
            "task_mutation_performed": False,
            "resource_mutation_performed": False,
            "tmux_mutation_performed": False,
            "worktree_mutation_performed": False,
            "historical_evidence_preserved": True,
            "recorded_at": "2026-07-15T10:01:00+00:00",
        }
        receipt = {**body, "receipt_sha256": workspace._sha256_json(body)}
        self.assertTrue(
            workspace._legacy_absence_receipt_valid(
                manifest, receipt, expected_plan_sha256="a" * 64
            )
        )
        mutated_body = {**body, "task_mutation_performed": True}
        mutated = {
            **mutated_body,
            "receipt_sha256": workspace._sha256_json(mutated_body),
        }
        self.assertFalse(workspace._legacy_absence_receipt_valid(manifest, mutated))
        incomplete_body = dict(body)
        incomplete_body.pop("liveness_sha256")
        incomplete = {
            **incomplete_body,
            "receipt_sha256": workspace._sha256_json(incomplete_body),
        }
        self.assertFalse(workspace._legacy_absence_receipt_valid(manifest, incomplete))


    def _handoff_ready_manifest(self) -> tuple[dict, list[dict]]:
        manifest = self.manifest()
        manifest["route_evidence"] = workspace._normalize_route_evidence(
            complete_route_evidence()
        )
        manifest["checkout_lifecycle"] = workspace._bind_writer_checkout_lifecycle(
            manifest
        )
        manifest["checkout_lifecycle"]["task"]["writer_task_id"] = manifest["tasks"]["writer"]
        workspace._write_manifest(manifest)
        leases = [
            {"resource_key": key}
            for key in manifest["resources"]["lease_keys"]
        ]
        return manifest, leases

    def _handoff_writer_task(
        self,
        manifest: dict,
        *,
        state: str = "failed",
        task_id: str | None = None,
    ) -> dict:
        attempt = workspace._writer_attempts(manifest)[0]
        return {
            "task_id": attempt["task_id"] if task_id is None else task_id,
            "host": workspace.AGENT_WORKSPACE_TASK_HOST,
            "state": state,
            "terminal": state in workspace.TERMINAL_TASK_STATES,
            "attempt": 1,
            "resume_policy": "never",
            "argv_sha256": attempt["task_argv_sha256"],
            "cwd": str(manifest["writer_worktree"]),
        }

    def needs_change_lane_candidate_fixture(
        self,
    ) -> tuple[dict, dict, dict, dict, dict, dict]:
        lane = self.lane_receipt(idempotency_key="p4-needs-change-candidate")
        manifest = self.lane_manifest(lane)
        (self.git.writer / "src" / "app.py").write_text(
            "revision = 1\n", encoding="utf-8"
        )
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        writer_result = workspace._materialize_writer_patch(
            manifest, snapshot, workspace._run
        )
        writer_receipt = workspace._role_receipt(manifest, "writer")
        self.assertIsInstance(writer_receipt, dict)
        candidate, candidate_reference = workspace._persist_candidate_evidence(
            manifest, snapshot, writer_result, writer_receipt
        )
        tests_receipt = signed_role_receipt("tests", manifest, snapshot)
        findings = [{"code": "p4-needs-change", "message": "revise candidate"}]
        review_receipt = signed_role_receipt(
            "review",
            manifest,
            snapshot,
            verdict="NEEDS_CHANGE",
            findings=findings,
        )
        workspace._atomic_json(
            workspace._role_receipt_path(
                manifest, "tests", attempt=1, candidate_round=1
            ),
            tests_receipt,
        )
        workspace._atomic_json(
            workspace._role_receipt_path(
                manifest, "review", attempt=1, candidate_round=1
            ),
            review_receipt,
        )
        verification_receipts, verification_summary, verification_references = (
            workspace._persist_verification_evidence(
                manifest,
                candidate,
                test_receipt=tests_receipt,
                review_receipt=review_receipt,
            )
        )
        self.assertEqual(verification_summary["outcome"], "NEEDS_CHANGE")
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        writer_task = self._handoff_writer_task(manifest, state="completed")
        collection = persist_collection(
            manifest,
            {
                "binding": manifest["binding"],
                "expected_base_head": manifest["expected_base_head"],
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
                "dirty": snapshot["dirty"],
                "base_drift": snapshot["base_drift"],
                "changed_paths": snapshot["changed_paths"],
                "scope_passed": snapshot["scope_passed"],
                "scope_violations": snapshot["scope_violations"],
                "integration_probe": snapshot["integration_probe"],
                "writer_final_attempt": 1,
                "writer_receipt_sha256": writer_receipt["receipt_sha256"],
                "writer_result": writer_result,
                "candidate_id": candidate["candidate_id"],
                "candidate_manifest": candidate,
                "candidate_receipt": candidate_reference,
                "verification_receipts": verification_receipts,
                "verification_references": verification_references,
                "verification_summary": verification_summary,
                "tests": {
                    "status": "passed",
                    "receipt_sha256": tests_receipt["receipt_sha256"],
                    "returncode": 0,
                },
                "review": {
                    "status": "passed",
                    "returncode": 0,
                    "verdict": "NEEDS_CHANGE",
                    "findings": findings,
                    "receipt_sha256": review_receipt["receipt_sha256"],
                },
                "task_ids": dict(manifest["tasks"]),
                "writer_task": writer_task,
                "original_writer_task_id": manifest["tasks"]["writer"],
                "effective_writer_task_id": manifest["tasks"]["writer"],
                "writer_attempts": workspace._writer_attempt_refs(manifest),
                "collected_at": workspace._utc(),
            },
        )
        return lane, workspace._manifest(manifest["workspace_id"]), collection, candidate, snapshot, writer_task

    def test_revision_dirty_preimage_matches_workspace_snapshot_and_detects_drift(self) -> None:
        manifest = self.manifest()
        (self.git.writer / "src" / "app.py").write_text(
            "revision = 1\n", encoding="utf-8"
        )
        (self.git.writer / "src" / "new.py").write_text(
            "new_value = 1\n", encoding="utf-8"
        )
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        observed = writer._dirty_preimage_sha256(
            self.git.writer,
            manifest["expected_base_head"],
            snapshot["writer_head"],
            snapshot["writer_branch"],
        )
        self.assertEqual(observed, snapshot["diff_sha256"])
        (self.git.writer / "src" / "app.py").write_text(
            "revision = 2\n", encoding="utf-8"
        )
        drifted = writer._dirty_preimage_sha256(
            self.git.writer,
            manifest["expected_base_head"],
            snapshot["writer_head"],
            snapshot["writer_branch"],
        )
        self.assertNotEqual(drifted, observed)

    def test_revision_writer_accepts_only_exact_dirty_preimage_before_agent_effect(self) -> None:
        manifest = self.manifest()
        target = self.git.writer / "src" / "app.py"
        target.write_text("revision = 1\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        expected = snapshot["diff_sha256"]
        output = self.state / "revision-writer-receipt.json"
        completed = types.SimpleNamespace(
            returncode=0,
            stdout_bytes=0,
            stderr_bytes=0,
            stdout_sha256=hashlib.sha256(b"").hexdigest(),
            stderr_sha256=hashlib.sha256(b"").hexdigest(),
            stdout_tail="",
            stderr_tail="",
            output_limit_exceeded=False,
        )
        prepared = types.SimpleNamespace(
            command=("true",),
            extra_read_only=(),
            extra_read_write=(),
            extra_directories=(),
            profile="test",
        )
        argv = [
            "--repository", str(self.git.writer),
            "--expected-base-head", manifest["expected_base_head"],
            "--expected-branch", manifest["writer_branch"],
            "--allowed-path", "src",
            "--expected-dirty-preimage-sha256", expected,
            "--output", str(output),
            "--", "true",
        ]
        with (
            mock.patch.object(writer, "prepare_external_agent_command", return_value=prepared),
            mock.patch.object(writer, "minimal_sandbox_argv", return_value=["true"]),
            mock.patch.object(writer, "runtime_sandbox_argv", return_value=["true"]),
            mock.patch.object(writer, "run_bounded_capture", return_value=completed) as execute,
        ):
            self.assertEqual(writer.main(argv), 0)
        execute.assert_called_once()
        receipt = json.loads(output.read_text())
        self.assertEqual(receipt["expected_dirty_preimage_sha256"], expected)
        self.assertEqual(receipt["observed_dirty_preimage_sha256"], expected)

        stale = expected
        target.write_text("revision = 2\n", encoding="utf-8")
        drift_output = self.state / "revision-writer-drift-receipt.json"
        drift_argv = [
            "--repository", str(self.git.writer),
            "--expected-base-head", manifest["expected_base_head"],
            "--expected-branch", manifest["writer_branch"],
            "--allowed-path", "src",
            "--expected-dirty-preimage-sha256", stale,
            "--output", str(drift_output),
            "--", "true",
        ]
        with (
            mock.patch.object(writer, "prepare_external_agent_command") as prepare,
            mock.patch.object(writer, "run_bounded_capture") as execute_drift,
            self.assertRaisesRegex(RuntimeError, "dirty Candidate preimage drifted"),
        ):
            writer.main(drift_argv)
        prepare.assert_not_called()
        execute_drift.assert_not_called()
        self.assertFalse(drift_output.exists())

    def test_untracked_fingerprint_rejects_symlink_and_hardlink_aliases(self) -> None:
        manifest = self.manifest()
        root = self.git.writer
        outside = root / "outside-source.txt"
        outside.write_text("outside\n", encoding="utf-8")
        symlink = root / "src" / "alias.py"
        symlink.symlink_to(outside)
        relative = PurePosixPath("src/alias.py")
        with self.assertRaises(workspace.AgentWorkspaceActionError):
            workspace._untracked_file_fingerprint(root, relative)
        with self.assertRaises(RuntimeError):
            writer._untracked_file_fingerprint(root, relative)
        symlink.unlink()

        source = root / "src" / "source.py"
        source.write_text("value = 1\n", encoding="utf-8")
        os.link(source, symlink)
        with self.assertRaises(workspace.AgentWorkspaceActionError):
            workspace._untracked_file_fingerprint(root, relative)
        with self.assertRaises(RuntimeError):
            writer._untracked_file_fingerprint(root, relative)

    def test_candidate_revision_starts_round_two_with_exact_preimage_and_archives_round_one(self) -> None:
        lane, manifest, collection, candidate, snapshot, writer_task = (
            self.needs_change_lane_candidate_fixture()
        )
        replacement = ["python3", "revision-writer.py"]
        candidate_path = workspace._candidate_receipt_paths(
            manifest, round_number=1
        )["candidate"]
        candidate_bytes = candidate_path.read_bytes()

        def task_status(task_id: str) -> dict:
            if task_id == "writer-task":
                return dict(writer_task)
            if task_id in {"tests-task", "review-task"}:
                return {
                    "task_id": task_id,
                    "state": "completed",
                    "terminal": True,
                }
            if task_id == "revision-writer-task":
                current = workspace._manifest(manifest["workspace_id"])
                attempt = workspace._writer_attempts(current)[1]
                return {
                    "task_id": task_id,
                    "host": workspace.AGENT_WORKSPACE_TASK_HOST,
                    "state": "running",
                    "terminal": False,
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": attempt["task_argv_sha256"],
                    "cwd": str(self.git.writer),
                }
            raise AssertionError(task_id)

        def task_start(**kwargs) -> dict:
            return {
                "task": {
                    "task_id": "revision-writer-task",
                    "host": kwargs["host"],
                    "state": "running",
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._task_argv_sha256(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.tasks, "grabowski_task_status", side_effect=task_status
            ),
            mock.patch.object(
                workspace.tasks, "grabowski_task_start", side_effect=task_start
            ) as start,
            mock.patch.object(
                workspace,
                "_role_toolchain_preflight",
                side_effect=lambda current, role_name, command: passing_toolchain_preflight(
                    current, role_name, command
                ),
            ),
            mock.patch.object(
                workspace,
                "_require_live_lane_binding",
                return_value={
                    "valid": True,
                    "lane_id": lane["lane_id"],
                    "receipt_sha256": lane["receipt_sha256"],
                },
            ),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            started = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
            repeated = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )

        self.assertEqual(started["state"], "writer_revision_started")
        self.assertEqual(repeated["state"], "writer_revision_already_started")
        self.assertEqual(start.call_count, 1)
        argv = start.call_args.kwargs["argv"]
        index = argv.index("--expected-dirty-preimage-sha256")
        self.assertEqual(argv[index + 1], snapshot["diff_sha256"])
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(stored["candidate_round"], 2)
        self.assertIsNone(stored["collection"])
        self.assertNotIn("frozen_writer", stored)
        self.assertEqual(stored["tasks"]["writer"], "writer-task")
        self.assertIsNone(stored["tasks"]["tests"] )
        self.assertIsNone(stored["tasks"]["review"] )
        self.assertEqual(stored["writer_final_attempt"], 2)
        attempt = stored["writer_attempts"][1]
        self.assertEqual(attempt["actor"], "candidate_revision")
        self.assertEqual(attempt["revision_candidate_id"], candidate["candidate_id"])
        self.assertEqual(attempt["revision_result_sha256"], collection["result_sha256"])
        self.assertEqual(attempt["revision_preimage_sha256"], snapshot["diff_sha256"])
        revision_request_path = workspace._revision_request_receipt_path(stored)
        self.assertTrue(revision_request_path.is_file())
        revision_request = workspace.execution_plan.validate_revision_request(
            json.loads(revision_request_path.read_text())
        )
        self.assertEqual(
            attempt["revision_request_id"], revision_request["revision_request_id"]
        )
        self.assertEqual(
            attempt["revision_request_sha256"], workspace._sha256_json(revision_request)
        )
        self.assertEqual(attempt["revision_request_path"], str(revision_request_path))
        self.assertEqual(revision_request["candidate_id"], candidate["candidate_id"])
        self.assertEqual(
            revision_request["verification_summary_sha256"],
            collection["verification_summary"]["summary_sha256"],
        )
        self.assertEqual(
            revision_request["findings_sha256"],
            collection["verification_summary"]["findings_sha256"],
        )
        self.assertEqual(
            stored["revision_history"][0]["revision_request"]["revision_request_id"],
            revision_request["revision_request_id"],
        )
        archive_path = workspace._collection_round_receipt_path(
            stored, round_number=1
        )
        self.assertTrue(archive_path.is_file())
        self.assertEqual(json.loads(archive_path.read_text()), collection)
        self.assertEqual(candidate_path.read_bytes(), candidate_bytes)
        self.assertEqual(
            workspace._writer_patch_path(stored, round_number=2).name,
            "writer-round-0002.patch",
        )
        self.assertEqual(
            workspace._role_receipt_path(
                stored, "review", attempt=1, candidate_round=2
            ).name,
            "review-receipt.round-0002.json",
        )
        tampered = dict(revision_request)
        tampered["candidate_id"] = "f" * 64
        revision_request_path.write_text(json.dumps(tampered), encoding="utf-8")
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "RevisionRequest.v1"
        ):
            workspace._effective_writer_attempt(stored)

    def test_status_recommends_candidate_revision_for_complete_needs_change(self) -> None:
        lane, manifest, _collection, candidate, _snapshot, writer_task = (
            self.needs_change_lane_candidate_fixture()
        )

        def task_status(task_id: str) -> dict:
            if task_id == "writer-task":
                return dict(writer_task)
            if task_id in {"tests-task", "review-task"}:
                return {
                    "task_id": task_id,
                    "state": "completed",
                    "terminal": True,
                }
            raise AssertionError(task_id)

        with (
            mock.patch.object(workspace.operator, "_require_operator_capability"),
            mock.patch.object(
                workspace.tasks, "grabowski_task_peek", side_effect=task_status
            ),
            mock.patch.object(workspace, "_tmux_has_session", return_value=False),
            mock.patch.object(
                workspace,
                "_lane_binding_status",
                return_value={
                    "valid": True,
                    "lane_id": lane["lane_id"],
                    "receipt_sha256": lane["receipt_sha256"],
                },
            ),
            mock.patch.object(
                workspace,
                "_require_live_lane_binding",
                side_effect=AssertionError("READ_ONLY candidate requested writer lane"),
            ) as writer_lane,
            mock.patch.object(
                workspace.operator, "_require_operator_mutation"
            ) as mutation_gate,
        ):
            status = workspace.grabowski_agent_workspace_status(
                manifest["workspace_id"]
            )

        writer_lane.assert_not_called()
        # The task/resource WAL inventory conditionally requires SHM mutation
        # admission even for a status projection; that permission was granted.
        mutation_gate.assert_any_call("resource_lease")
        self.assertTrue(status["candidate_revision"]["eligible"])
        self.assertEqual(
            status["candidate_revision"]["candidate_id"], candidate["candidate_id"]
        )
        self.assertEqual(status["candidate_revision"]["round"], 1)
        self.assertEqual(status["candidate_revision"]["next_round"], 2)
        self.assertEqual(status["candidate_revision"]["verification_outcome"], "NEEDS_CHANGE")
        self.assertEqual(
            status["recommended_next_action"],
            "writer_handoff_for_candidate_revision",
        )

    def test_round_two_collection_rejects_stale_round_one_candidate_for_adoption(self) -> None:
        _lane, manifest, _collection, first_candidate, _snapshot, _writer_task = (
            self.needs_change_lane_candidate_fixture()
        )
        original = workspace._manifest(manifest["workspace_id"])
        original["candidate_round"] = 2
        original["collection"] = None
        original.pop("frozen_writer", None)
        workspace._write_manifest(original)
        (self.git.writer / "src" / "app.py").write_text(
            "revision = 2\n", encoding="utf-8"
        )
        snapshot = workspace._git_snapshot(original, workspace._run)
        writer_result = workspace._materialize_writer_patch(
            original, snapshot, workspace._run
        )
        writer_receipt = signed_receipt(
            {
                "schema_version": 1,
                "role": "writer",
                "round": 2,
                "head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
            }
        )
        candidate, candidate_reference = workspace._persist_candidate_evidence(
            original,
            snapshot,
            writer_result,
            writer_receipt,
            round_number=2,
        )
        tests_receipt = signed_role_receipt("tests", original, snapshot)
        review_receipt = signed_role_receipt("review", original, snapshot)
        workspace._atomic_json(
            workspace._role_receipt_path(
                original, "tests", attempt=1, candidate_round=2
            ),
            tests_receipt,
        )
        workspace._atomic_json(
            workspace._role_receipt_path(
                original, "review", attempt=1, candidate_round=2
            ),
            review_receipt,
        )
        receipts, summary, references = workspace._persist_verification_evidence(
            original,
            candidate,
            test_receipt=tests_receipt,
            review_receipt=review_receipt,
        )
        collection = persist_collection(
            original,
            {
                "writer_head": snapshot["writer_head"],
                "diff_sha256": snapshot["diff_sha256"],
                "dirty": snapshot["dirty"],
                "changed_paths": snapshot["changed_paths"],
                "scope_passed": snapshot["scope_passed"],
                "scope_violations": snapshot["scope_violations"],
                "writer_result": writer_result,
                "writer_receipt_sha256": writer_receipt["receipt_sha256"],
                "candidate_id": candidate["candidate_id"],
                "candidate_manifest": candidate,
                "candidate_receipt": candidate_reference,
                "verification_receipts": receipts,
                "verification_references": references,
                "verification_summary": summary,
            },
        )
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError,
            "adoption candidate binding",
        ):
            workspace._adoption_collection_evidence(
                workspace._manifest(original["workspace_id"]),
                expected_candidate_id=first_candidate["candidate_id"],
                expected_result_sha256=collection["result_sha256"],
            )

    def test_writer_attempts_legacy_manifest_synthesizes_redacted_attempt_one(self) -> None:
        manifest = self.manifest()
        attempts = workspace._writer_attempts(manifest)
        refs = workspace._writer_attempt_refs(manifest)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0]["attempt"], 1)
        self.assertEqual(attempts[0]["task_id"], "writer-task")
        self.assertEqual(attempts[0]["command"], manifest["commands"]["writer"])
        self.assertEqual(workspace._writer_final_attempt(manifest), 1)
        self.assertNotIn("command", refs[0])
        self.assertEqual(refs[0]["command_sha256"], attempts[0]["command_sha256"])

    def test_writer_handoff_starts_attempt_two_preserves_original_and_is_idempotent(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        original_task = manifest["tasks"]["writer"]
        original_command = list(manifest["commands"]["writer"])
        original_receipt_path = workspace._role_receipt_path(manifest, "writer")
        original_receipt = original_receipt_path.read_bytes()
        replacement = ["python3", "replacement-writer.py"]

        def task_status(task_id: str) -> dict:
            current = workspace._manifest(manifest["workspace_id"])
            attempt = next(
                item
                for item in workspace._writer_attempts(current)
                if item["task_id"] == task_id
            )
            state = "failed" if task_id == "writer-task" else "running"
            return {
                "task_id": task_id,
                "host": workspace.AGENT_WORKSPACE_TASK_HOST,
                "state": state,
                "attempt": 1,
                "resume_policy": "never",
                "argv_sha256": attempt["task_argv_sha256"],
                "cwd": str(self.git.writer),
            }

        def task_start(**kwargs) -> dict:
            return {
                "task": {
                    "task_id": "replacement-writer-task",
                    "host": kwargs["host"],
                    "state": "running",
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._task_argv_sha256(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.tasks, "grabowski_task_status", side_effect=task_status),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=task_start) as start,
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
            same = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
            different = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], ["python3", "different.py"]
            )

        self.assertEqual(result["state"], "writer_handoff_started")
        self.assertEqual(same["state"], "writer_handoff_already_started")
        self.assertEqual(same["handoff_status"], "idempotent")
        self.assertEqual(different["state"], "writer_handoff_limit_reached")
        self.assertEqual(start.call_count, 1)
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(stored["tasks"]["writer"], original_task)
        self.assertEqual(stored["commands"]["writer"], original_command)
        self.assertEqual(original_receipt_path.read_bytes(), original_receipt)
        self.assertEqual(stored["writer_final_attempt"], 2)
        self.assertEqual(len(stored["writer_attempts"]), 2)
        self.assertEqual(stored["writer_attempts"][1]["task_id"], "replacement-writer-task")
        self.assertEqual(len(stored["writer_attempts"][1]["launch_nonce"]), 24)
        self.assertEqual(
            stored["writer_attempts"][1]["launch_nonce_sha256"],
            hashlib.sha256(stored["writer_attempts"][1]["launch_nonce"].encode()).hexdigest(),
        )
        self.assertIn("--launch-nonce", start.call_args.kwargs["argv"])
        self.assertEqual(
            stored["checkout_lifecycle"]["task"]["writer_task_id"], original_task
        )
        self.assertEqual(
            stored["checkout_lifecycle"]["task"]["effective_writer_task_id"],
            "replacement-writer-task",
        )
        self.assertEqual(
            stored["checkout_lifecycle"]["task"]["writer_attempt_task_ids"],
            [original_task, "replacement-writer-task"],
        )
        self.assertEqual(
            stored["writer_attempts"][1]["receipt_path"],
            str(workspace._role_receipt_path(stored, "writer", attempt=2)),
        )
        self.assertNotIn("writer_handoff", stored["task_start_intents"])
        self.assertNotIn("command", result["attempt_record"])

    def test_writer_handoff_idempotent_readback_rejects_task_binding_drift(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        replacement = ["python3", "replacement-writer.py"]
        drift = {"enabled": False}

        def task_status(task_id: str) -> dict:
            current = workspace._manifest(manifest["workspace_id"])
            attempt = next(
                item
                for item in workspace._writer_attempts(current)
                if item["task_id"] == task_id
            )
            argv_sha256 = attempt["task_argv_sha256"]
            if task_id == "replacement-writer-task" and drift["enabled"]:
                argv_sha256 = "f" * 64
            return {
                "task_id": task_id,
                "host": workspace.AGENT_WORKSPACE_TASK_HOST,
                "state": "failed" if task_id == "writer-task" else "running",
                "attempt": 1,
                "resume_policy": "never",
                "argv_sha256": argv_sha256,
                "cwd": str(self.git.writer),
            }

        def task_start(**kwargs) -> dict:
            return {
                "task": {
                    "task_id": "replacement-writer-task",
                    "host": kwargs["host"],
                    "state": "running",
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._task_argv_sha256(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks, "grabowski_task_status", side_effect=task_status
            ),
            mock.patch.object(
                workspace.tasks, "grabowski_task_start", side_effect=task_start
            ) as start,
            mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            started = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
            drift["enabled"] = True
            repeated = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )

        self.assertEqual(started["state"], "writer_handoff_started")
        self.assertEqual(
            repeated["state"], "writer_handoff_task_binding_mismatch"
        )
        self.assertEqual(repeated["handoff_status"], "blocked")
        self.assertEqual(
            repeated["binding_reasons"], ["writer_task_argv_mismatch"]
        )
        self.assertEqual(start.call_count, 1)


    def test_writer_handoff_blocks_running_completed_and_unknown_writer_states(self) -> None:
        expected_reason = {
            "running": "writer_not_terminal",
            "completed": "writer_not_failed",
            "outcome_unknown": "writer_outcome_reconcile_required",
            "interrupted": "writer_outcome_reconcile_required",
        }
        for state, reason in expected_reason.items():
            with self.subTest(state=state):
                manifest, leases = self._handoff_ready_manifest()
                with (
                    mock.patch.object(workspace.operator, "_require_operator_mutation"),
                    mock.patch.object(
                        workspace.tasks,
                        "grabowski_task_status",
                        return_value=self._handoff_writer_task(
                            manifest, state=state
                        ),
                    ),
                    mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
                    mock.patch.object(workspace.resources, "list_resources", return_value=leases),
                ):
                    result = workspace.grabowski_agent_workspace_writer_handoff(
                        manifest["workspace_id"], ["python3", "replacement.py"]
                    )
                self.assertEqual(result["state"], "writer_handoff_blocked")
                self.assertIn(reason, result["writer_handoff"]["reasons"])
                start.assert_not_called()

    def test_writer_handoff_start_failure_leaves_reconcile_intent_without_consuming_attempt(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=RuntimeError("launch unknown")) as start,
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_list",
                return_value={"tasks": [], "pagination": {"has_more": False}},
            ),
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
        ):
            with self.assertRaisesRegex(RuntimeError, "launch unknown"):
                workspace.grabowski_agent_workspace_writer_handoff(
                    manifest["workspace_id"], ["python3", "replacement.py"]
                )
            blocked = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], ["python3", "replacement.py"]
            )
        self.assertEqual(start.call_count, 1)
        self.assertEqual(blocked["state"], "writer_handoff_start_unresolved")
        self.assertTrue(blocked["reconcile_required"])
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertIn("writer_handoff", stored["task_start_intents"])
        self.assertNotIn("writer_attempts", stored)
        self.assertNotIn("writer_final_attempt", stored)


    def test_writer_handoff_reconciles_one_exact_started_task_without_retry(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        replacement = ["python3", "replacement.py"]
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=RuntimeError("response lost")) as start,
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
        ):
            with self.assertRaisesRegex(RuntimeError, "response lost"):
                workspace.grabowski_agent_workspace_writer_handoff(
                    manifest["workspace_id"], replacement
                )
        pending = workspace._manifest(manifest["workspace_id"])
        intent = pending["task_start_intents"]["writer_handoff"]
        candidate = {
            "task_id": "reconciled-writer-task",
            "host": workspace.AGENT_WORKSPACE_TASK_HOST,
            "state": "running",
            "attempt": 1,
            "resume_policy": "never",
            "argv_sha256": intent["task_argv_sha256"],
            "cwd": str(self.git.writer),
            "created_at_unix": intent["created_at_unix"],
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_list",
                return_value={
                    "tasks": [candidate],
                    "pagination": {"has_more": False, "next_cursor": None},
                },
            ) as task_list,
            mock.patch.object(workspace.tasks, "grabowski_task_start") as second_start,
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
        self.assertEqual(start.call_count, 1)
        second_start.assert_not_called()
        task_list.assert_called_once()
        self.assertEqual(result["state"], "writer_handoff_start_reconciled")
        self.assertEqual(result["handoff_status"], "reconciled")
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(stored["writer_final_attempt"], 2)
        self.assertEqual(stored["writer_attempts"][1]["task_id"], "reconciled-writer-task")
        self.assertTrue(stored["writer_attempts"][1]["start_reconciled"])
        self.assertEqual(
            stored["writer_attempts"][1]["launch_nonce"], intent["launch_nonce"]
        )
        self.assertNotIn("launch_nonce", result["attempt_record"])
        self.assertIn("launch_nonce_sha256", result["attempt_record"])
        self.assertNotIn("writer_handoff", stored["task_start_intents"])



    def test_writer_handoff_reconciliation_preserves_intent_previous_state(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        replacement = ["python3", "replacement.py"]
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_start",
                side_effect=RuntimeError("response lost"),
            ),
            mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "response lost"):
                workspace.grabowski_agent_workspace_writer_handoff(
                    manifest["workspace_id"], replacement
                )

        pending = workspace._manifest(manifest["workspace_id"])
        intent = pending["task_start_intents"]["writer_handoff"]
        candidate = {
            "task_id": "reconciled-writer-task",
            "host": workspace.AGENT_WORKSPACE_TASK_HOST,
            "state": "running",
            "attempt": 1,
            "resume_policy": "never",
            "argv_sha256": intent["task_argv_sha256"],
            "cwd": str(self.git.writer),
            "created_at_unix": intent["created_at_unix"],
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(
                    manifest, state="cancelled"
                ),
            ),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_list",
                return_value={
                    "tasks": [candidate],
                    "pagination": {"has_more": False, "next_cursor": None},
                },
            ),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )

        self.assertEqual(result["state"], "writer_handoff_start_reconciled")
        self.assertEqual(result["attempt_record"]["previous_state"], "failed")
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(stored["writer_attempts"][1]["previous_state"], "failed")


    def test_writer_handoff_preflight_failure_does_not_consume_attempt(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        replacement = ["missing-writer-tool", "--write"]
        failed_preflight = {
            "passed": False,
            "command_sha256": workspace._sha256_json(replacement),
            "failure_classification": "environment_toolchain_failure",
            "missing_executable": True,
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace, "_role_toolchain_preflight", return_value=failed_preflight),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
        self.assertEqual(result["state"], "writer_toolchain_preflight_failed")
        self.assertFalse(result["attempt_consumed"])
        start.assert_not_called()
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertNotIn("writer_attempts", stored)
        self.assertNotIn("writer_final_attempt", stored)
        self.assertEqual(
            stored["writer_handoff_preflight_blocks"][-1]["proposed_attempt"], 2
        )

    def test_writer_handoff_preflight_history_is_bounded(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ),
        ):
            for index in range(workspace.MAX_WRITER_HANDOFF_PREFLIGHT_BLOCKS + 5):
                command = ["missing-writer-tool", f"--probe={index}"]
                failed_preflight = {
                    "passed": False,
                    "command_sha256": workspace._sha256_json(command),
                    "failure_classification": "environment_toolchain_failure",
                    "missing_executable": True,
                }
                with mock.patch.object(
                    workspace,
                    "_role_toolchain_preflight",
                    return_value=failed_preflight,
                ):
                    result = workspace.grabowski_agent_workspace_writer_handoff(
                        manifest["workspace_id"], command
                    )
                self.assertEqual(result["state"], "writer_toolchain_preflight_failed")

        start.assert_not_called()
        stored = workspace._manifest(manifest["workspace_id"])
        blocks = stored["writer_handoff_preflight_blocks"]
        self.assertEqual(len(blocks), workspace.MAX_WRITER_HANDOFF_PREFLIGHT_BLOCKS)
        self.assertEqual(
            blocks[-1]["command_sha256"],
            workspace._sha256_json(
                [
                    "missing-writer-tool",
                    f"--probe={workspace.MAX_WRITER_HANDOFF_PREFLIGHT_BLOCKS + 4}",
                ]
            ),
        )
        self.assertNotIn("writer_attempts", stored)
        self.assertNotIn("writer_final_attempt", stored)

    def test_writer_handoff_rejects_malformed_preflight_history(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        manifest["writer_handoff_preflight_blocks"] = ["invalid"]
        workspace._write_manifest(manifest)
        failed_preflight = {
            "passed": False,
            "command_sha256": workspace._sha256_json(
                ["missing-writer-tool", "--write"]
            ),
            "failure_classification": "environment_toolchain_failure",
            "missing_executable": True,
        }
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(
                workspace, "_role_toolchain_preflight", return_value=failed_preflight
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
            mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ),
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], ["missing-writer-tool", "--write"]
            )

        self.assertEqual(
            result["state"], "writer_handoff_preflight_history_invalid"
        )
        self.assertFalse(result["attempt_consumed"])
        start.assert_not_called()


    def test_writer_handoff_proven_absent_start_clears_only_intent(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        replacement = ["python3", "replacement.py"]
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=RuntimeError("response lost")),
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
        ):
            with self.assertRaisesRegex(RuntimeError, "response lost"):
                workspace.grabowski_agent_workspace_writer_handoff(
                    manifest["workspace_id"], replacement
                )
        pending = workspace._manifest(manifest["workspace_id"])
        pending["task_start_intents"]["writer_handoff"]["created_at_unix"] -= 20
        workspace._write_manifest(pending)
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_list",
                return_value={"tasks": [], "pagination": {"has_more": False}},
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as second_start,
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
        second_start.assert_not_called()
        self.assertEqual(
            result["state"], "writer_handoff_start_absent_intent_cleared"
        )
        self.assertTrue(result["retry_allowed_on_new_call"])
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertNotIn("writer_handoff", stored["task_start_intents"])
        self.assertNotIn("writer_attempts", stored)
        self.assertNotIn("writer_final_attempt", stored)



    def _use_quiescent_handoff_checkout_snapshot(self, label: str) -> None:
        # Positive READ_ONLY status checks both stores through immutable
        # snapshots. Setup-time writer connections can retain WAL/SHM under
        # Python 3.12; keep live-WAL rejection covered by separate tests.
        for module, stem in (
            (workspace.checkouts, "checkout"),
            (workspace.resources, "resource"),
        ):
            original = module.CHECKOUT_DB if stem == "checkout" else module.RESOURCE_DB
            snapshot = self.root / f"handoff-{label}-{stem}.sqlite3"
            source = sqlite3.connect(original)
            target = sqlite3.connect(snapshot)
            try:
                source.backup(target)
            finally:
                target.close()
                source.close()
            for suffix in ("-wal", "-shm"):
                self.assertFalse(Path(str(snapshot) + suffix).exists())
            scope = mock.patch.object(
                module, "CHECKOUT_DB" if stem == "checkout" else "RESOURCE_DB", snapshot
            )
            scope.start()
            self.addCleanup(scope.stop)

    def test_writer_handoff_eligibility_reports_each_authority_blocker(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        self._use_quiescent_handoff_checkout_snapshot("authority-blockers")
        writer = self._handoff_writer_task(manifest)
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        with mock.patch.object(workspace.resources, "list_resources", return_value=leases):
            self.assertTrue(
                workspace._writer_handoff_eligibility(manifest, writer, snapshot)["eligible"]
            )

        cases: list[tuple[str, dict, dict, str]] = []
        route_manifest = dict(manifest)
        route_manifest["route_evidence"] = None
        cases.append(("route", route_manifest, dict(snapshot), "route_evidence_incomplete"))
        collection_manifest = dict(manifest)
        collection_manifest["collection"] = {"state": "observing"}
        cases.append(("collection", collection_manifest, dict(snapshot), "collection_already_started"))
        frozen_manifest = dict(manifest)
        frozen_manifest["frozen_writer"] = {"writer_head": manifest["expected_base_head"]}
        cases.append(("frozen", frozen_manifest, dict(snapshot), "writer_already_frozen"))
        closed_manifest = dict(manifest)
        closed_manifest["close_receipt"] = {"closed": True}
        cases.append(("closed", closed_manifest, dict(snapshot), "workspace_closed"))
        intent_manifest = dict(manifest)
        intent_manifest["task_start_intents"] = {"other": {"nonce": "x"}}
        cases.append(("intent", intent_manifest, dict(snapshot), "task_start_reconcile_required"))
        lifecycle_manifest = dict(manifest)
        lifecycle_manifest["checkout_lifecycle"] = None
        cases.append(("lifecycle", lifecycle_manifest, dict(snapshot), "checkout_lifecycle_missing"))
        dirty = dict(snapshot)
        dirty["dirty"] = True
        cases.append(("dirty", dict(manifest), dirty, "writer_worktree_not_clean"))
        head = dict(snapshot)
        head["writer_head"] = "f" * 40
        cases.append(("head", dict(manifest), head, "writer_head_mismatch"))
        branch = dict(snapshot)
        branch["writer_branch_matches"] = False
        cases.append(("branch", dict(manifest), branch, "writer_branch_mismatch"))
        drift = dict(snapshot)
        drift["base_drift"] = True
        cases.append(("drift", dict(manifest), drift, "base_drift"))
        scope = dict(snapshot)
        scope["scope_passed"] = False
        cases.append(("scope", dict(manifest), scope, "scope_violation"))

        for label, candidate_manifest, candidate_snapshot, reason in cases:
            with self.subTest(label=label), mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ):
                result = workspace._writer_handoff_eligibility(
                    candidate_manifest, writer, candidate_snapshot
                )
                self.assertFalse(result["eligible"])
                self.assertIn(reason, result["reasons"])

        with mock.patch.object(workspace.resources, "list_resources", return_value=[]):
            result = workspace._writer_handoff_eligibility(manifest, writer, snapshot)
        self.assertIn("workspace_lease_missing", result["reasons"])

        with (
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
            mock.patch.object(workspace.checkouts, "_lifecycle_bindings", return_value={}),
        ):
            result = workspace._writer_handoff_eligibility(manifest, writer, snapshot)
        self.assertIn("checkout_lifecycle_unbound", result["reasons"])

    def test_writer_handoff_eligibility_accepts_current_lane_retained_active_projection(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        self._use_quiescent_handoff_checkout_snapshot("retained-projection")
        lifecycle = dict(manifest["checkout_lifecycle"])
        lifecycle.pop("phase", None)
        lifecycle["state"] = "retained"
        lifecycle["terminal_decision"] = "retain"
        lifecycle["identity"] = {"state": "active"}
        manifest["checkout_lifecycle"] = lifecycle
        writer = self._handoff_writer_task(manifest)
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        with mock.patch.object(workspace.resources, "list_resources", return_value=leases):
            result = workspace._writer_handoff_eligibility(manifest, writer, snapshot)
        self.assertTrue(result["eligible"], result["reasons"])

        invalid_projections = (
            {**lifecycle, "terminal_decision": "archive"},
            {**lifecycle, "state": "archived"},
            {**lifecycle, "identity": {"state": "terminal"}},
            {**lifecycle, "identity": None},
        )
        for candidate in invalid_projections:
            with self.subTest(candidate=candidate), mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ):
                manifest["checkout_lifecycle"] = candidate
                result = workspace._writer_handoff_eligibility(
                    manifest, writer, snapshot
                )
                self.assertFalse(result["eligible"])
                self.assertIn("checkout_lifecycle_mismatch", result["reasons"])

    def test_writer_handoff_eligibility_rejects_original_task_binding_drift(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        mutations = {
            "host": "other-host",
            "argv_sha256": "f" * 64,
            "cwd": "/tmp/rebound-writer",
            "attempt": 2,
            "resume_policy": "always",
        }
        expected = {
            "host": "writer_task_host_mismatch",
            "argv_sha256": "writer_task_argv_mismatch",
            "cwd": "writer_task_cwd_mismatch",
            "attempt": "writer_task_attempt_mismatch",
            "resume_policy": "writer_task_resume_policy_mismatch",
        }
        for field, value in mutations.items():
            with self.subTest(field=field), mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ):
                writer = self._handoff_writer_task(manifest)
                writer[field] = value
                result = workspace._writer_handoff_eligibility(
                    manifest, writer, snapshot
                )
                self.assertFalse(result["eligible"])
                self.assertIn(expected[field], result["reasons"])

    def test_writer_handoff_revalidates_git_and_leases_before_start(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        clean = workspace._git_snapshot(manifest, workspace._run)
        changed = dict(clean)
        changed["dirty"] = True
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace, "_git_snapshot", side_effect=[clean, changed]),
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
            mock.patch.object(workspace.resources, "renew_resources") as renew,
            mock.patch.object(workspace.tasks, "grabowski_task_start") as start,
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], ["python3", "replacement.py"]
            )
        self.assertEqual(result["state"], "writer_handoff_revalidation_blocked")
        self.assertIn("writer_worktree_not_clean", result["writer_handoff"]["reasons"])
        renew.assert_not_called()
        start.assert_not_called()
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertNotIn("writer_handoff", stored["task_start_intents"])
        self.assertNotIn("writer_attempts", stored)

    def test_writer_handoff_binds_revalidated_previous_state(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        replacement = ["python3", "replacement.py"]
        observed_states = iter(("failed", "cancelled"))

        def task_status(task_id: str) -> dict:
            return self._handoff_writer_task(
                manifest, state=next(observed_states), task_id=task_id
            )

        def task_start(**kwargs) -> dict:
            return {
                "task": {
                    "task_id": "replacement-writer-task",
                    "host": kwargs["host"],
                    "state": "running",
                    "attempt": 1,
                    "resume_policy": "never",
                    "argv_sha256": workspace._task_argv_sha256(kwargs["argv"]),
                    "cwd": kwargs["cwd"],
                }
            }

        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks, "grabowski_task_status", side_effect=task_status
            ),
            mock.patch.object(
                workspace.tasks, "grabowski_task_start", side_effect=task_start
            ),
            mock.patch.object(
                workspace.resources, "list_resources", return_value=leases
            ),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )

        self.assertEqual(result["state"], "writer_handoff_started")
        self.assertEqual(result["attempt_record"]["previous_state"], "cancelled")
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertEqual(stored["writer_attempts"][1]["previous_state"], "cancelled")


    def test_writer_handoff_start_reconciliation_fails_closed_on_ambiguity(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        replacement = ["python3", "replacement.py"]
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start", side_effect=RuntimeError("response lost")),
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
        ):
            with self.assertRaisesRegex(RuntimeError, "response lost"):
                workspace.grabowski_agent_workspace_writer_handoff(
                    manifest["workspace_id"], replacement
                )
        pending = workspace._manifest(manifest["workspace_id"])
        intent = pending["task_start_intents"]["writer_handoff"]
        candidates = [
            {
                "task_id": task_id,
                "host": workspace.AGENT_WORKSPACE_TASK_HOST,
                "state": "running",
                "argv_sha256": intent["task_argv_sha256"],
                "cwd": str(self.git.writer),
                "created_at_unix": intent["created_at_unix"],
            }
            for task_id in ("candidate-a", "candidate-b")
        ]
        with (
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_status",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_list",
                return_value={"tasks": candidates, "pagination": {"has_more": False}},
            ),
            mock.patch.object(workspace.tasks, "grabowski_task_start") as retry_start,
        ):
            result = workspace.grabowski_agent_workspace_writer_handoff(
                manifest["workspace_id"], replacement
            )
        retry_start.assert_not_called()
        self.assertEqual(result["state"], "writer_handoff_start_ambiguous")
        self.assertEqual(result["candidate_task_ids"], ["candidate-a", "candidate-b"])
        stored = workspace._manifest(manifest["workspace_id"])
        self.assertIn("writer_handoff", stored["task_start_intents"])
        self.assertNotIn("writer_attempts", stored)

    def test_writer_attempt_history_rejects_extra_or_rebound_attempts(self) -> None:
        manifest = self.manifest()
        first = workspace._writer_attempts(manifest)[0]
        second = {
            "attempt": 2,
            "actor": "operator_handoff",
            "task_id": "replacement",
            "command": ["python3", "replacement.py"],
            "command_sha256": workspace._sha256_json(["python3", "replacement.py"]),
            "task_argv_sha256": "a" * 64,
            "receipt_path": str(workspace._role_receipt_path(manifest, "writer", attempt=2)),
            "expected_base_head": manifest["expected_base_head"],
            "expected_branch": manifest["writer_branch"],
            "previous_task_id": "wrong-original",
            "previous_state": "failed",
        }
        manifest["writer_attempts"] = [first, second]
        manifest["writer_final_attempt"] = 2
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "previous task"):
            workspace._writer_attempts(manifest)
        second["previous_task_id"] = first["task_id"]
        third = dict(second)
        third["attempt"] = 3
        manifest["writer_attempts"] = [first, second, third]
        manifest["writer_final_attempt"] = 3
        with self.assertRaisesRegex(workspace.AgentWorkspaceError, "exceeds"):
            workspace._writer_attempts(manifest)


    def test_writer_attempt_history_rejects_mutated_original_binding(self) -> None:
        mutations = {
            "command": ["python3", "forged-writer.py"],
            "expected_base_head": "f" * 40,
            "expected_branch": "feat/forged-writer",
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                manifest = self.manifest()
                first = workspace._writer_attempts(manifest)[0]
                first[field] = value
                manifest["writer_attempts"] = [first]
                with self.assertRaisesRegex(
                    workspace.AgentWorkspaceError,
                    "does not match original binding",
                ):
                    workspace._writer_attempts(manifest)


    def test_status_exposes_eligible_redacted_writer_handoff(self) -> None:
        manifest, leases = self._handoff_ready_manifest()
        # Positive READ_ONLY status needs quiescent copies of both stores.
        # Python 3.12 can retain setup-time resource or checkout WAL sidecars.
        checkout_snapshot = self.root / "handoff-status-snapshot.sqlite3"
        resource_snapshot = self.root / "handoff-resource-snapshot.sqlite3"
        for original, snapshot in (
            (workspace.checkouts.CHECKOUT_DB, checkout_snapshot),
            (workspace.resources.RESOURCE_DB, resource_snapshot),
        ):
            source = sqlite3.connect(original)
            target = sqlite3.connect(snapshot)
            try:
                source.backup(target)
            finally:
                target.close()
                source.close()
            for suffix in ("-wal", "-shm"):
                self.assertFalse(Path(str(snapshot) + suffix).exists())
        with (
            mock.patch.object(workspace.checkouts, "CHECKOUT_DB", checkout_snapshot),
            mock.patch.object(workspace.resources, "RESOURCE_DB", resource_snapshot),
            mock.patch.object(
                workspace.tasks,
                "grabowski_task_peek",
                return_value=self._handoff_writer_task(manifest),
            ),
            mock.patch.object(workspace.resources, "list_resources", return_value=leases),
            mock.patch.object(workspace, "_tmux_has_session", return_value=True),
        ):
            status = workspace._status_data(manifest)
        self.assertTrue(status["writer_handoff"]["eligible"])
        self.assertEqual(status["recommended_next_action"], "writer_handoff")
        self.assertEqual(status["writer_final_attempt"], 1)
        self.assertEqual(status["tasks"]["writer"]["task_id"], "writer-task")
        self.assertEqual(status["original_writer_task"]["task_id"], "writer-task")
        self.assertNotIn("command", status["writer_attempts"][0])
        for snapshot in (checkout_snapshot, resource_snapshot):
            for suffix in ("-wal", "-shm"):
                self.assertFalse(Path(str(snapshot) + suffix).exists())

    def test_collect_uses_attempt_two_task_and_receipt(self) -> None:
        manifest = self.manifest()
        replacement = ["python3", "replacement-writer.py"]
        attempt_one = workspace._writer_attempts(manifest)[0]
        launch_nonce = "0123456789abcdef01234567"
        attempt_two_argv = workspace._writer_task_argv(
            manifest, command=replacement, attempt=2, launch_nonce=launch_nonce
        )
        attempt_two = {
            "attempt": 2,
            "actor": "operator_handoff",
            "task_id": "replacement-writer-task",
            "command": replacement,
            "command_sha256": workspace._sha256_json(replacement),
            "task_argv_sha256": workspace._task_argv_sha256(attempt_two_argv),
            "receipt_path": str(workspace._role_receipt_path(manifest, "writer", attempt=2)),
            "expected_base_head": manifest["expected_base_head"],
            "expected_branch": manifest["writer_branch"],
            "previous_task_id": "writer-task",
            "previous_state": "failed",
            "started_at": "2026-07-18T19:00:00+00:00",
            "launch_nonce": launch_nonce,
            "launch_nonce_sha256": hashlib.sha256(launch_nonce.encode()).hexdigest(),
        }
        manifest["writer_attempts"] = [attempt_one, attempt_two]
        manifest["writer_final_attempt"] = 2
        (self.git.writer / "src" / "app.py").write_text("value = 22\n", encoding="utf-8")
        snapshot = workspace._git_snapshot(manifest, workspace._run)
        manifest["tasks"].update({"tests": "tests-task", "review": "review-task"})
        manifest["frozen_writer"] = {
            "writer_head": snapshot["writer_head"],
            "diff_sha256": snapshot["diff_sha256"],
            "dirty": snapshot["dirty"],
            "writer_result": workspace._materialize_writer_patch(manifest, snapshot, workspace._run),
        }
        workspace._write_manifest(manifest)
        writer_receipt = signed_receipt(
            {
                "role": "writer",
                "expected_base_head": self.git.base,
                "expected_branch": "feat/writer",
                "allowed_paths": ["src"],
                "allowed_paths_sha256": workspace._sha256_json(["src"]),
                "command_sha256": workspace._sha256_json(replacement),
                "launch_nonce": launch_nonce,
                "head_before": self.git.base,
                "branch_before": "feat/writer",
                "head_after": self.git.base,
                "branch_after": "feat/writer",
                "sandbox": "bubblewrap-minimal-root-bounded-writable-paths-v1",
                "git_common_dir_mode": "read_only",
                "returncode": 0,
            }
        )
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "writer", attempt=2), writer_receipt
        )
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "tests"),
            signed_role_receipt("tests", manifest, snapshot),
        )
        workspace._atomic_json(
            workspace._role_receipt_path(manifest, "review"),
            signed_role_receipt("review", manifest, snapshot),
        )

        def task_status(task_id: str) -> dict:
            value = {"task_id": task_id, "state": "completed"}
            if task_id == "replacement-writer-task":
                value.update(
                    {
                        "host": workspace.AGENT_WORKSPACE_TASK_HOST,
                        "argv_sha256": attempt_two["task_argv_sha256"],
                        "cwd": str(self.git.writer),
                    }
                )
            return value

        with (
            mock.patch.object(workspace.tasks, "grabowski_task_status", side_effect=task_status),
            mock.patch.object(workspace.operator, "_require_operator_mutation"),
            mock.patch.object(workspace.base, "_append_audit"),
        ):
            result = workspace.grabowski_agent_workspace_collect(manifest["workspace_id"])
        self.assertEqual(result["state"], "complete")
        self.assertEqual(result["result"]["writer_final_attempt"], 2)
        self.assertEqual(
            result["result"]["effective_writer_task_id"], "replacement-writer-task"
        )
        self.assertEqual(result["result"]["original_writer_task_id"], "writer-task")
        self.assertEqual(
            result["result"]["writer_receipt_sha256"], writer_receipt["receipt_sha256"]
        )
        self.assertNotIn("command", result["result"]["writer_attempts"][1])


    def test_prearchive_recovery_reuses_exact_persisted_archive_fence(self) -> None:
        manifest = {"workspace_id": "ws-recovery"}
        plan = {
            "repository": "/repo",
            "writer_worktree": "/repo/wt",
            "checkout": {
                "checkout_key": "key",
                "head": "a" * 40,
                "branch": "topic",
                "physical_identity": {"physical_identity_sha256": "checkout-identity"},
            },
        }
        archive = {"archive_id": "archive-123"}
        fence = {
            "checkout_key": "key",
            "operation": "archive",
            "operation_id": "archive-123",
            "owner_id": "owner",
            "evidence": {
                "archive_id": "archive-123",
                "checkout_key": "key",
                "owner_id": "owner",
                "repo": "/repo",
                "checkout_path": "/repo/wt",
                "expected_head": "a" * 40,
                "expected_branch": "topic",
                "expected_physical_identity": {
                    "physical_identity_sha256": "checkout-identity"
                },
            },
        }
        with (
            mock.patch.object(
                workspace.checkouts,
                "_active_checkout_operation_uncertainties",
                return_value=[fence],
            ),
            mock.patch.object(
                workspace.checkouts,
                "_load_archive",
                return_value=archive,
            ),
            mock.patch.object(
                workspace,
                "_workspace_archive_post_state",
            ) as post_state,
            mock.patch.object(
                workspace,
                "_workspace_reconcile_checkout_uncertainty",
                return_value={"outcome": "confirmed_success"},
            ) as reconcile,
        ):
            recovered = workspace._workspace_recover_persisted_archive_uncertainty(
                manifest,
                plan,
                owner="owner",
            )
        self.assertEqual(recovered["state"], "archive_verified")
        self.assertEqual(recovered["archive"], archive)
        self.assertIs(recovered["fence"], fence)
        post_state.assert_called_once()
        reconcile.assert_not_called()

    def test_prearchive_recovery_fails_closed_on_conflicting_fence(self) -> None:
        plan = {
            "repository": "/repo",
            "writer_worktree": "/repo/wt",
            "checkout": {
                "checkout_key": "key",
                "head": "a" * 40,
                "branch": "topic",
                "physical_identity": {"physical_identity_sha256": "checkout-identity"},
            },
        }
        exact = {
            "checkout_key": "key",
            "operation": "archive",
            "operation_id": "archive-123",
            "owner_id": "owner",
            "evidence": {
                "archive_id": "archive-123",
                "checkout_key": "key",
                "owner_id": "owner",
                "repo": "/repo",
                "checkout_path": "/repo/wt",
                "expected_head": "a" * 40,
                "expected_branch": "topic",
                "expected_physical_identity": {
                    "physical_identity_sha256": "checkout-identity"
                },
            },
        }
        conflict = {
            **exact,
            "operation_id": "archive-456",
            "evidence": {
                **exact["evidence"],
                "archive_id": "archive-456",
            },
        }
        with mock.patch.object(
            workspace.checkouts,
            "_active_checkout_operation_uncertainties",
            return_value=[exact, conflict],
        ):
            with self.assertRaisesRegex(
                workspace.AgentWorkspaceActionError,
                "conflicting checkout uncertainty fence",
            ):
                workspace._workspace_recover_persisted_archive_uncertainty(
                    {},
                    plan,
                    owner="owner",
                )


if __name__ == "__main__":
    unittest.main()
