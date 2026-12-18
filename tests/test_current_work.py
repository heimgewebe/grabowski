from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_current_work as current_work


REPOSITORY = "/home/alex/repos/grabowski"


def task(
    task_id: str,
    state: str = "running",
    *,
    cwd: str = "/home/alex/repos/grabowski",
    updated: int = 20,
    action_required: bool = False,
    action_reason: str = "",
    resource_keys: list[str] | None = None,
) -> dict:
    return {
        "task_id": task_id,
        "state": state,
        "host": "heim-pc",
        "unit": f"grabowski-task-{task_id}.service",
        "cwd": cwd,
        "lease_owner_id": f"task:{task_id}",
        "resource_keys": resource_keys or [],
        "created_at_unix": 10,
        "updated_at_unix": updated,
        "recommended_next_action": "inspect",
        "action_required": action_required,
        "action_reason": action_reason,
    }


def lease(owner_id: str, resource_key: str, *, updated: int = 30) -> dict:
    return {
        "resource_key": resource_key,
        "owner_id": owner_id,
        "purpose": "test",
        "acquired_at_unix": 10,
        "updated_at_unix": updated,
        "expires_at_unix": 1000,
    }


def checkout(
    key: str,
    path: str,
    *,
    dirty: bool = False,
    task_ids: list[str] | None = None,
    owner_ids: list[str] | None = None,
    processes: list[dict] | None = None,
    blocking: bool = False,
    is_main: bool = False,
    cleanup_candidate: bool = False,
    lifecycle_state: str = "active",
    binding_owner: str | None = None,
    binding_phase: str | None = None,
    binding_consistent: bool = True,
    retention_active: bool = False,
    retention_until_unix: int | None = None,
    drift_reasons: list[str] | None = None,
) -> dict:
    binding = (
        {
            "owner_id": binding_owner,
            "phase": binding_phase,
            "source": {"kind": "bureau-task", "id": "T095"},
        }
        if binding_owner is not None
        else None
    )
    retention = (
        {
            "owner_id": binding_owner or "operator:test-retention",
            "retention_until_unix": retention_until_unix,
        }
        if retention_until_unix is not None
        else None
    )
    return {
        "checkout_key": key,
        "path": path,
        "head": "a" * 40,
        "branch": "feat/test",
        "is_main": is_main,
        "status": {"dirty": dirty, "entry_count": 1 if dirty else 0},
        "coordination": {
            "blocking": blocking,
            "tasks": [{"task_id": item} for item in task_ids or []],
            "resource_leases": [
                {"owner_id": item, "resource_key": f"path:{path}"}
                for item in owner_ids or []
            ],
            "processes": processes or [],
        },
        "lifecycle": {
            "state": lifecycle_state,
            "binding": binding,
            "retention": retention,
        },
        "lifecycle_state": lifecycle_state,
        "lifecycle_decision": {
            "binding_present": binding is not None,
            "binding_phase": binding_phase,
            "binding_consistent": binding_consistent,
            "binding_drift_reasons": drift_reasons or [],
            "retention_active": retention_active,
        },
        "cleanup_candidate": cleanup_candidate,
    }




def attention(
    task_id: str,
    classification: str,
    *,
    state: str = "failed",
    decision: str | None = None,
) -> dict:
    return {
        "task_id": task_id,
        "attempt": 1,
        "state": state,
        "classification": classification,
        "decision": decision,
        "authority": "bureau:test",
        "evidence_ref": f"evidence:{task_id}",
        "outcome_receipt_sha256": "a" * 64,
        "evidence_error": None,
    }

def worker(
    worker_id: str,
    *,
    state: str = "running",
    action_required: bool = False,
    reason: str = "",
) -> dict:
    return {
        "worker_id": worker_id,
        "state": state,
        "unit": f"grabowski-worker-{worker_id}.service",
        "created_at_unix": 10,
        "updated_at_unix": 40,
        "projection": {
            "fresh": True,
            "action_required": action_required,
            "reason": reason,
        },
    }


def project(**overrides: object) -> dict:
    payload = {
        "tasks_payload": {"tasks": [], "pagination": {"has_more": False}},
        "attention_payload": {"records": [], "pagination": {"has_more": False}},
        "resources_payload": {"leases": [], "count": 0, "truncated": False},
        "checkout_payloads": [{"repository": REPOSITORY, "worktrees": []}],
        "repository_filters": [REPOSITORY],
        "tmux_payload": {"returncode": 0, "stdout": ""},
        "process_payload": {"returncode": 0, "lines": []},
        "browser_payload": {"workers": [], "has_more": False},
        "gui_payload": {"workers": [], "has_more": False},
        "reconciliation_payload": {
            "bindings": [],
            "pagination": {"has_more": False},
            "task_checkout_presence": {},
            "task_checkout_presence_complete": True,
        },
        "generated_at_unix": 100,
        "limit": 20,
    }
    payload.update(overrides)
    return current_work.build_current_work_projection(**payload)


class CurrentWorkProjectionTests(unittest.TestCase):
    def test_task_lease_and_checkout_form_one_authority_bound_group(self) -> None:
        task_id = "abc123"
        result = project(
            tasks_payload={"tasks": [task(task_id)], "pagination": {"has_more": False}},
            resources_payload={
                "leases": [lease(f"task:{task_id}", "path:/tmp/work")],
                "count": 1,
                "truncated": False,
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "checkout-a",
                            "/home/alex/repos/grabowski",
                            task_ids=[task_id],
                            owner_ids=[f"task:{task_id}"],
                            blocking=True,
                        )
                    ],
                }
            ],
        )
        self.assertEqual(result["count"], 1)
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(group["binding_status"], "authority-bound")
        self.assertEqual(len(group["authority_refs"]), 1)
        self.assertEqual(len(group["lease_refs"]), 1)
        self.assertEqual(len(group["checkout_refs"]), 1)

    def test_terminal_task_with_live_lease_is_attention(self) -> None:
        task_id = "done123"
        result = project(
            tasks_payload={
                "tasks": [task(task_id, "completed")],
                "pagination": {"has_more": False},
            },
            resources_payload={
                "leases": [lease(f"task:{task_id}", "repo:/tmp/repo")],
                "count": 1,
                "truncated": False,
            },
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("terminal-task-with-live-surfaces", group["action_reasons"])

    def test_completed_task_without_current_surface_is_omitted(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("done456", "completed")],
                "pagination": {"has_more": False},
            }
        )
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["total_projected"], 0)

    def test_historical_failed_task_without_current_surface_is_omitted(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("failed1", "failed")],
                "pagination": {"has_more": False},
            }
        )
        self.assertEqual(result["count"], 0)

    def test_explicit_task_attention_evidence_keeps_terminal_failure_visible(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("failed2", "failed")],
                "pagination": {"has_more": False},
            },
            attention_payload={
                "records": [attention("failed2", "invalid_evidence")],
                "pagination": {"has_more": False},
            },
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("attention-invalid_evidence", group["action_reasons"])
        self.assertTrue(
            any(ref["source"] == "task-attention-decision-evidence" for ref in group["authority_refs"])
        )

    def test_outcome_unknown_remains_attention_without_other_surface(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("unknown1", "outcome_unknown")],
                "pagination": {"has_more": False},
            }
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("task-outcome_unknown", group["action_reasons"])

    def test_worker_attention_is_preserved(self) -> None:
        result = project(
            browser_payload={
                "workers": [
                    worker(
                        "0123456789abcdefabcd",
                        state="interrupted",
                        action_required=True,
                        reason="systemd-observation-ambiguous",
                    )
                ],
                "has_more": False,
            }
        )
        group = result["work"][0]
        self.assertEqual(group["binding_status"], "authority-bound")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("systemd-observation-ambiguous", group["action_reasons"])

    def test_workspace_lease_binds_tmux_and_process(self) -> None:
        workspace = "gaw-bound-1"
        result = project(
            resources_payload={
                "leases": [
                    lease(
                        f"agent-workspace:{workspace}",
                        f"workspace:{workspace}",
                    )
                ],
                "count": 1,
                "truncated": False,
            },
            tmux_payload={"returncode": 0, "stdout": f"{workspace}\t4\t0\t80\n"},
            process_payload={
                "returncode": 0,
                "lines": [
                    "123 1 S 10 python3 -m grabowski_agent_workspace pane "
                    f"{workspace} writer --secret token"
                ],
            },
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"workspace:{workspace}")
        self.assertEqual(group["binding_status"], "lease-bound")
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(len(group["physical_refs"]["tmux_sessions"]), 1)
        self.assertEqual(len(group["physical_refs"]["processes"]), 1)
        serialized = str(result)
        self.assertNotIn("--secret", serialized)
        self.assertNotIn("token", serialized)

    def test_physical_only_workspace_is_attention_not_active(self) -> None:
        workspace = "gaw-orphan-1"
        result = project(
            tmux_payload={"returncode": 0, "stdout": f"{workspace}\t4\t0\t80\n"},
            process_payload={
                "returncode": 0,
                "lines": [
                    "124 1 S 11 python3 -m grabowski_agent_workspace pane "
                    f"{workspace} tests"
                ],
            },
        )
        group = result["work"][0]
        self.assertEqual(group["binding_status"], "physical-only")
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertIn(
            "physical-workspace-rescue-candidate", group["action_reasons"]
        )

    def test_unbound_tmux_and_coding_agent_are_hygiene_rescue_candidates(self) -> None:
        result = project(
            tmux_payload={"returncode": 0, "stdout": "manual-shell\t1\t0\t70\n"},
            process_payload={
                "returncode": 0,
                "lines": [
                    "200 1 S 12 claude claude --api-key very-secret prompt text"
                ],
            },
        )
        self.assertEqual(result["unbound_physical"]["tmux_total_unbound"], 1)
        self.assertEqual(result["unbound_physical"]["process_total_unbound"], 1)
        process_sample = result["unbound_physical"]["processes"][0]
        self.assertEqual(process_sample["executable"], "claude")
        self.assertNotIn("arguments", process_sample)
        self.assertNotIn("very-secret", str(result))
        work_ids = {group["work_id"] for group in result["work"]}
        self.assertIn("physical-tmux-rescue:manual-shell", work_ids)
        self.assertIn("physical-process-rescue:200", work_ids)
        for group in result["work"]:
            self.assertEqual(group["projection_state"], "hygiene")
            self.assertEqual(group["work_class"], "hygiene")

    def test_coding_agent_parent_chain_protects_foreign_tmux_work_and_counts_pool(self) -> None:
        identity_material = {
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "executable": "claude",
            "pid": 200,
            "ppid": 150,
            "start_ticks": 987654,
        }
        identity_sha256 = current_work._digest(identity_material)
        result = project(
            process_payload={
                "returncode": 0,
                "lines": [
                    "100 1 S 1000 tmux: server /usr/local/bin/tmux new-session -d -s cockpit-work-1",
                    "150 100 S 900 bash /bin/bash",
                    "200 150 S 800 claude claude --model sonnet --secret hidden",
                ],
                "identities": [
                    {**identity_material, "identity_sha256": identity_sha256}
                ],
            }
        )
        lifecycle = result["coding_agent_process_lifecycle"]
        self.assertEqual(lifecycle["counts"]["protected"], 1)
        self.assertEqual(lifecycle["counts"]["unbound"], 0)
        self.assertEqual(lifecycle["provider_pool_sessions"]["claude-pro"], 1)
        self.assertEqual(
            lifecycle["provider_pool_lifecycle_sessions"]["claude-pro"]["protected"],
            1,
        )
        protected = next(
            group
            for group in result["work"]
            if group["work_id"].startswith("physical-process-protected:")
        )
        self.assertEqual(protected["projection_state"], "active")
        self.assertFalse(protected["action_required"])
        process = protected["physical_refs"]["processes"][0]
        self.assertEqual(process["identity_status"], "strong")
        self.assertEqual(process["process_identity_sha256"], identity_sha256)
        self.assertNotIn("hidden", str(result))

    def test_coding_agent_inherits_workspace_binding_from_parent_process(self) -> None:
        workspace = "gaw-parent-bound"
        result = project(
            resources_payload={
                "leases": [
                    lease(
                        f"agent-workspace:{workspace}",
                        f"workspace:{workspace}",
                    )
                ],
                "count": 1,
                "truncated": False,
            },
            process_payload={
                "returncode": 0,
                "lines": [
                    "150 1 S 90 python3 -m grabowski_agent_workspace pane "
                    f"{workspace} writer",
                    "200 150 S 80 claude claude --model sonnet",
                ],
            },
        )
        group = next(
            item for item in result["work"] if item["work_id"] == f"workspace:{workspace}"
        )
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(
            group["physical_refs"]["processes"][0]["workspace_id"], workspace
        )
        self.assertEqual(
            result["coding_agent_process_lifecycle"]["counts"]["active"], 1
        )
        self.assertEqual(result["unbound_physical"]["process_total_unbound"], 0)

    def test_tunnel_child_codex_app_server_is_protected_infrastructure_not_pool_use(self) -> None:
        result = project(
            process_payload={
                "returncode": 0,
                "lines": [
                    "300 1 S 100 tunnel-client /home/alex/.local/bin/tunnel-client run --profile grabowski",
                    "301 300 S 90 codex codex app-server",
                ],
                "argv_by_pid": {301: ["codex", "app-server"]},
            }
        )
        lifecycle = result["coding_agent_process_lifecycle"]
        self.assertEqual(lifecycle["counts"]["infrastructure"], 1)
        self.assertEqual(lifecycle["provider_pool_sessions"], {})
        self.assertEqual(result["unbound_physical"]["process_total_unbound"], 0)
        self.assertFalse(
            any(
                group["work_id"].startswith("physical-process")
                for group in result["work"]
            )
        )

    def test_zombie_coding_agent_remains_visible_without_consuming_pool(self) -> None:
        parsed = current_work.parse_processes(
            {
                "returncode": 0,
                "lines": [
                    "3389613 3753978 ZNs 205773 codex [codex] <defunct>",
                ],
            }
        )

        self.assertEqual(parsed["count"], 1)
        process = parsed["processes"][0]
        self.assertEqual(process["state"], "ZNs")
        self.assertEqual(process["executable"], "codex")
        self.assertEqual(process["command_class"], "other")
        self.assertEqual(parsed["coding_agent_argv_partial_count"], 0)
        self.assertEqual(parsed["provider_pool_sessions"], {})
        self.assertEqual(
            parsed["lifecycle_counts"],
            {"active": 0, "protected": 0, "unbound": 0, "infrastructure": 0},
        )

    def test_codex_prompt_text_cannot_spoof_app_server_or_model_selection(self) -> None:
        parsed = current_work.parse_processes(
            {
                "returncode": 0,
                "lines": [
                    "200 1 S 10 codex codex --model gpt-5.6-sol exec prompt mentions app-server and gpt-5.3-codex-spark"
                ],
                "argv_by_pid": {
                    200: [
                        "codex", "--model=gpt-5.6-sol", "exec",
                        "prompt mentions app-server and gpt-5.3-codex-spark",
                    ]
                },
            }
        )
        self.assertEqual(parsed["provider_pool_sessions"], {"openai-agentic": 1})
        self.assertEqual(parsed["lifecycle_counts"]["unbound"], 1)

    def test_dirty_unbound_checkout_is_hygiene_not_coordination_blocking(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "dirty-one",
                            "/home/alex/repos/.worktrees/dirty-one",
                            dirty=True,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["binding_status"], "checkout-bound")
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["work_class"], "hygiene")
        self.assertIn("dirty-checkout-visible", group["action_reasons"])
        self.assertNotIn("dirty-checkout", group["action_reasons"])

    def test_dirty_checkout_with_exact_live_operation_lease_is_active(self) -> None:
        owner = "operator:active-edit"
        path = "/home/alex/repos/.worktrees/active-edit"
        result = project(
            resources_payload={
                "leases": [lease(owner, f"path:{path}")],
                "count": 1,
                "truncated": False,
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "active-edit",
                            path,
                            dirty=True,
                            owner_ids=[owner],
                        )
                    ],
                }
            ],
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"operation:{owner}")
        self.assertEqual(group["projection_state"], "active")
        self.assertFalse(group["action_required"])
        self.assertNotIn("dirty-checkout", group["action_reasons"])

    def test_dirty_main_checkout_with_exact_live_operation_lease_remains_blocking(self) -> None:
        owner = "operator:main-edit"
        path = REPOSITORY
        record = checkout("main", path, dirty=True, owner_ids=[owner])
        record["is_main"] = True
        result = project(
            resources_payload={
                "leases": [lease(owner, f"path:{path}")],
                "count": 1,
                "truncated": False,
            },
            checkout_payloads=[
                {"repository": REPOSITORY, "worktrees": [record]}
            ],
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"operation:{owner}")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertTrue(group["action_required"])
        self.assertIn("dirty-main-checkout", group["action_reasons"])

    def test_dirty_retained_checkout_with_unrelated_live_lease_is_hygiene(self) -> None:
        owner = "operator:retained-edit"
        path = "/home/alex/repos/.worktrees/retained-edit"
        record = checkout("retained-edit", path, dirty=True)
        record["lifecycle"]["retention"] = {"owner_id": owner}
        result = project(
            resources_payload={
                "leases": [lease(owner, "path:/home/alex/repos/.worktrees/other-edit")],
                "count": 1,
                "truncated": False,
            },
            checkout_payloads=[
                {"repository": REPOSITORY, "worktrees": [record]}
            ],
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"operation:{owner}")
        # Unrelated leases keep the owner group active; dirty alone is not coordination-blocking.
        self.assertEqual(group["projection_state"], "active")
        self.assertTrue(group["action_required"])
        self.assertIn("dirty-checkout-visible", group["action_reasons"])
        self.assertNotIn("dirty-checkout-resource-overlap", group["action_reasons"])

    def test_dirty_checkout_with_resource_overlap_is_coordination_blocking(self) -> None:
        path = "/home/alex/repos/.worktrees/overlap-edit"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "overlap-edit",
                            path,
                            dirty=True,
                            blocking=True,
                            owner_ids=["operator:other"],
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("dirty-checkout-resource-overlap", group["action_reasons"])

    def test_dirty_checkout_bound_to_terminal_task_remains_blocking(self) -> None:
        task_id = "terminal-edit"
        path = "/home/alex/repos/.worktrees/terminal-edit"
        result = project(
            tasks_payload={
                "tasks": [
                    task(
                        task_id,
                        "completed",
                        cwd=path,
                        resource_keys=[f"path:{path}"],
                    )
                ],
                "pagination": {"has_more": False},
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "terminal-edit",
                            path,
                            dirty=True,
                            task_ids=[task_id],
                        )
                    ],
                }
            ],
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertTrue(group["action_required"])
        self.assertIn("terminal-task-with-live-surfaces", group["action_reasons"])

    def test_clean_unbound_checkout_is_not_current_work(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "clean-old",
                            "/home/alex/repos/.worktrees/clean-old",
                            lifecycle_state="unclassified_clean",
                        )
                    ],
                }
            ]
        )
        self.assertEqual(result["count"], 0)

    def test_cleanup_candidate_without_remote_security_is_ready_hygiene(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "cleanup-one",
                            "/home/alex/repos/.worktrees/cleanup-one",
                            cleanup_candidate=True,
                            lifecycle_state="cleanup_candidate",
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertIn("cleanup-candidate-ready", group["action_reasons"])

    def test_cleanup_candidate_with_retention_is_hygiene_not_blocking(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "cleanup-retained",
                            "/home/alex/repos/.worktrees/cleanup-retained",
                            cleanup_candidate=True,
                            lifecycle_state="cleanup_candidate",
                            retention_active=True,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["work_class"], "hygiene")
        self.assertIn("cleanup-candidate-retention-active", group["action_reasons"])
        self.assertNotIn(
            "cleanup-candidate-coordination-blocked", group["action_reasons"]
        )

    def test_cleanup_candidate_remote_secured_ready_is_hygiene(self) -> None:
        record = checkout(
            "cleanup-ready",
            "/home/alex/repos/.worktrees/cleanup-ready",
            cleanup_candidate=True,
            lifecycle_state="cleanup_candidate",
        )
        record["remote_secured"] = True
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [record]}]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertIn("cleanup-candidate-ready", group["action_reasons"])

    def test_dirty_main_checkout_is_attention(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "main-dirty",
                            REPOSITORY,
                            dirty=True,
                            is_main=True,
                            lifecycle_state="main",
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertIn("dirty-main-checkout", group["action_reasons"])

    def test_unbound_checkout_process_is_physical_attention(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "physical-one",
                            "/home/alex/repos/.worktrees/physical-one",
                            processes=[{"pid": 88, "command": "python3"}],
                            lifecycle_state="unclassified_clean",
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["binding_status"], "physical-only")
        self.assertIn(
            "physical-checkout-rescue-candidate", group["action_reasons"]
        )
        self.assertEqual(group["projection_state"], "hygiene")

    def test_ambiguous_checkout_binding_is_explicit(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("taska"), task("taskb")],
                "pagination": {"has_more": False},
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "ambiguous-one",
                            "/home/alex/repos/grabowski",
                            owner_ids=["task:taska", "task:taskb"],
                            blocking=True,
                        )
                    ],
                }
            ],
        )
        groups = {item["work_id"]: item for item in result["work"]}
        attached = [item for item in groups.values() if item["checkout_refs"]]
        self.assertEqual(len(attached), 1)
        self.assertEqual(attached[0]["binding_status"], "ambiguous")
        self.assertEqual(set(attached[0]["related_work_ids"]), {"task:taska", "task:taskb"})

    def test_main_child_path_leases_are_overlap_without_exact_ownership(self) -> None:
        leases = [
            lease("operator:source-edit", f"path:{REPOSITORY}/src"),
            lease("operator:test-edit", f"path:{REPOSITORY}/tests"),
        ]
        for dirty in (False, True):
            with self.subTest(dirty=dirty):
                record = checkout(
                    "main", REPOSITORY, is_main=True, dirty=dirty,
                    blocking=True, lifecycle_state="main",
                )
                record["branch"] = "main"
                record["coordination"]["resource_leases"] = leases
                result = project(
                    resources_payload={
                        "leases": leases, "count": len(leases), "truncated": False,
                    },
                    checkout_payloads=[
                        {"repository": REPOSITORY, "worktrees": [record]}
                    ],
                )
                groups = {item["work_id"]: item for item in result["work"]}
                for group in groups.values():
                    self.assertNotIn(
                        "ambiguous-exact-checkout-bindings", group["action_reasons"]
                    )
                    if not dirty:
                        self.assertFalse(group["action_required"])
                main = groups["checkout:main"]
                self.assertEqual(main["binding"]["kind"], "checkout")
                overlaps = [
                    ref for ref in main["heuristic_refs"]
                    if ref["kind"] == "checkout-resource-overlap"
                ]
                self.assertEqual(
                    {ref["owner_id"] for ref in overlaps},
                    {item["owner_id"] for item in leases},
                )
                self.assertTrue(all(ref["authority"] is False for ref in overlaps))
                for item in leases:
                    self.assertFalse(groups[f"operation:{item['owner_id']}"]["checkout_refs"])
                if dirty:
                    self.assertEqual(main["projection_state"], "blocking")
                    self.assertTrue(main["action_required"])
                    self.assertIn("dirty-main-checkout", main["action_reasons"])

    def test_main_root_path_and_branch_leases_remain_exact(self) -> None:
        owner = "operator:main-owner"
        for resource_key in (
            f"path:{REPOSITORY}",
            f"path:{REPOSITORY}/",
            f"repo:{REPOSITORY}:branch:main",
        ):
            with self.subTest(resource_key=resource_key):
                record = checkout(
                    "main", REPOSITORY, is_main=True, blocking=True,
                    lifecycle_state="main",
                )
                record["branch"] = "main"
                leases = [lease(owner, resource_key)]
                record["coordination"]["resource_leases"] = leases
                result = project(
                    resources_payload={
                        "leases": leases, "count": 1, "truncated": False,
                    },
                    checkout_payloads=[
                        {"repository": REPOSITORY, "worktrees": [record]}
                    ],
                )
                self.assertEqual(result["count"], 1)
                group = result["work"][0]
                self.assertEqual(group["work_id"], f"operation:{owner}")
                self.assertEqual(group["checkout_refs"][0]["checkout_key"], "main")
                self.assertEqual(group["projection_state"], "active")
                self.assertFalse(group["action_required"])

    def test_linked_worktree_child_path_lease_remains_exact(self) -> None:
        owner = "operator:linked-edit"
        path = "/home/alex/repos/.worktrees/linked-edit"
        leases = [lease(owner, f"path:{path}/src/module.py")]
        for dirty in (False, True):
            with self.subTest(dirty=dirty):
                record = checkout("linked-edit", path, dirty=dirty, blocking=True)
                record["coordination"]["resource_leases"] = leases
                result = project(
                    resources_payload={
                        "leases": leases, "count": 1, "truncated": False,
                    },
                    checkout_payloads=[
                        {"repository": REPOSITORY, "worktrees": [record]}
                    ],
                )
                self.assertEqual(result["count"], 1)
                group = result["work"][0]
                self.assertEqual(group["work_id"], f"operation:{owner}")
                self.assertEqual(group["checkout_refs"][0]["checkout_key"], "linked-edit")
                self.assertEqual(group["projection_state"], "active")
                self.assertFalse(group["action_required"])

    def test_managed_active_checkout_with_retention_only_remains_active(self) -> None:
        owner = "operator:managed-active"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-active",
                            "/home/alex/repos/.worktrees/managed-active",
                            lifecycle_state="retained",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=True,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"operation:{owner}")
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(group["work_class"], "operational")
        self.assertFalse(group["action_required"])
        self.assertNotIn("managed-active-retention-only", group["action_reasons"])
        binding_ref = next(
            ref for ref in group["authority_refs"]
            if ref["source"] == "checkout-lifecycle-binding"
        )
        self.assertEqual(binding_ref["phase"], "active")
        self.assertTrue(binding_ref["consistent"])

    def test_managed_active_checkout_without_retention_remains_active(self) -> None:
        owner = "operator:managed-expired"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-expired",
                            "/home/alex/repos/.worktrees/managed-expired",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(group["work_class"], "operational")
        self.assertFalse(group["action_required"])
        self.assertNotIn(
            "managed-active-lifecycle-attention", group["action_reasons"]
        )
        self.assertEqual(
            group["next_convergence_action"],
            "monitor active work execution",
        )

    def test_managed_active_checkout_with_proven_expired_retention_is_hygiene(self) -> None:
        owner = "operator:managed-expired-proven"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-expired-proven",
                            "/home/alex/repos/.worktrees/managed-expired-proven",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertTrue(group["checkout_refs"][0]["retention_expiration_proven"])
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["work_class"], "hygiene")
        self.assertTrue(group["action_required"])
        self.assertIn("managed-active-retention-expired", group["action_reasons"])

    def test_managed_active_checkout_with_terminal_history_worker_is_hygiene(self) -> None:
        owner = "worker:w1"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-worker-expired",
                            "/home/alex/repos/.worktrees/managed-worker-expired",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ],
            browser_payload={
                "workers": [worker("w1", state="completed")],
                "has_more": False,
            },
            view="history",
        )
        group = next(item for item in result["work"] if item["work_id"] == owner)
        self.assertEqual(group["worker_refs"][0]["state"], "completed")
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["work_class"], "hygiene")
        self.assertIn("managed-active-retention-expired", group["action_reasons"])

    def test_managed_active_checkout_with_interrupted_worker_is_resumable(self) -> None:
        owner = "worker:w1"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-worker-interrupted",
                            "/home/alex/repos/.worktrees/managed-worker-interrupted",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ],
            browser_payload={
                "workers": [worker("w1", state="interrupted")],
                "has_more": False,
            },
            gui_payload={"workers": [], "has_more": False},
            view="history",
        )
        group = next(item for item in result["work"] if item["work_id"] == owner)
        self.assertEqual(group["worker_refs"][0]["state"], "interrupted")
        self.assertEqual(group["projection_state"], "resumable")
        self.assertEqual(group["work_class"], "operational")
        self.assertIn("worker-interrupted", group["action_reasons"])
        self.assertNotIn("managed-active-retention-expired", group["action_reasons"])
        self.assertEqual(
            group["next_convergence_action"],
            "inspect resumable work group and attention state",
        )

    def test_managed_active_worker_checkout_with_truncated_registry_remains_active(self) -> None:
        owner = "worker:w1"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-worker-partial",
                            "/home/alex/repos/.worktrees/managed-worker-partial",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ],
            browser_payload={"workers": [], "has_more": True},
            gui_payload={"workers": [], "has_more": False},
        )
        group = next(item for item in result["work"] if item["work_id"] == owner)
        self.assertTrue(result["source_truncation"]["browser_workers"])
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(group["work_class"], "operational")
        self.assertNotIn("managed-active-retention-expired", group["action_reasons"])

    def test_managed_active_task_checkout_with_truncated_task_ledger_remains_active(self) -> None:
        owner = "task:t1"
        result = project(
            tasks_payload={"tasks": [], "pagination": {"has_more": True}},
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-task-partial",
                            "/home/alex/repos/.worktrees/managed-task-partial",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ],
        )
        group = next(item for item in result["work"] if item["work_id"] == owner)
        self.assertTrue(result["source_truncation"]["tasks"])
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(group["work_class"], "operational")
        self.assertNotIn("managed-active-retention-expired", group["action_reasons"])

    def test_unrelated_worker_truncation_does_not_block_operator_hygiene(self) -> None:
        owner = "operator:managed-expired-unrelated-partial"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-expired-unrelated-partial",
                            "/home/alex/repos/.worktrees/managed-expired-unrelated-partial",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ],
            browser_payload={"workers": [], "has_more": True},
        )
        group = result["work"][0]
        self.assertTrue(result["source_truncation"]["browser_workers"])
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["work_class"], "hygiene")
        self.assertIn("managed-active-retention-expired", group["action_reasons"])

    def test_managed_active_checkout_with_running_worker_remains_active(self) -> None:
        owner = "worker:w1"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-worker-live",
                            "/home/alex/repos/.worktrees/managed-worker-live",
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ],
            browser_payload={
                "workers": [worker("w1", state="running")],
                "has_more": False,
            },
            view="history",
        )
        group = next(item for item in result["work"] if item["work_id"] == owner)
        self.assertEqual(group["worker_refs"][0]["state"], "running")
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(group["work_class"], "operational")
        self.assertNotIn("managed-active-retention-expired", group["action_reasons"])

    def test_managed_active_checkout_with_process_remains_active(self) -> None:
        owner = "operator:managed-live"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-live",
                            "/home/alex/repos/.worktrees/managed-live",
                            processes=[{"pid": 42, "command": "python"}],
                            lifecycle_state="managed_active_attention",
                            binding_owner=owner,
                            binding_phase="active",
                            retention_active=False,
                            retention_until_unix=1,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertTrue(group["checkout_refs"][0]["retention_expiration_proven"])
        self.assertEqual(group["projection_state"], "active")
        self.assertEqual(group["work_class"], "operational")
        self.assertFalse(group["action_required"])
        self.assertNotIn(
            "managed-active-retention-expired", group["action_reasons"]
        )
        self.assertEqual(
            group["next_convergence_action"],
            "monitor active work execution",
        )

    def test_managed_active_mixed_stale_and_retained_checkout_remains_active(self) -> None:
        owner = "operator:managed-mixed"
        stale = checkout(
            "managed-stale",
            "/home/alex/repos/.worktrees/managed-stale",
            lifecycle_state="managed_active_attention",
            binding_owner=owner,
            binding_phase="active",
            retention_active=False,
            retention_until_unix=1,
        )
        live = checkout(
            "managed-live",
            "/home/alex/repos/.worktrees/managed-live",
            lifecycle_state="retained",
            binding_owner=owner,
            binding_phase="active",
            retention_active=True,
        )
        for worktrees in ([stale, live], [live, stale]):
            with self.subTest(order=[item["checkout_key"] for item in worktrees]):
                result = project(
                    checkout_payloads=[
                        {"repository": REPOSITORY, "worktrees": worktrees}
                    ]
                )
                group = result["work"][0]
                self.assertEqual(group["projection_state"], "active")
                self.assertEqual(group["work_class"], "operational")
                self.assertFalse(group["action_required"])
                self.assertNotIn(
                    "managed-active-lifecycle-attention", group["action_reasons"]
                )

    def test_dirty_and_retained_active_group_work_class_is_order_independent(self) -> None:
        owner = "operator:managed-dirty-mixed"
        dirty = checkout(
            "managed-dirty",
            "/home/alex/repos/.worktrees/managed-dirty",
            dirty=True,
            lifecycle_state="managed_active_attention",
            binding_owner=owner,
            binding_phase="active",
            retention_active=False,
        )
        live = checkout(
            "managed-retained",
            "/home/alex/repos/.worktrees/managed-retained",
            lifecycle_state="retained",
            binding_owner=owner,
            binding_phase="active",
            retention_active=True,
        )
        for worktrees in ([dirty, live], [live, dirty]):
            with self.subTest(order=[item["checkout_key"] for item in worktrees]):
                result = project(
                    checkout_payloads=[
                        {"repository": REPOSITORY, "worktrees": worktrees}
                    ]
                )
                group = result["work"][0]
                self.assertEqual(group["projection_state"], "active")
                self.assertEqual(group["work_class"], "operational")
                self.assertTrue(group["action_required"])
                self.assertIn("dirty-checkout-visible", group["action_reasons"])
                self.assertNotIn(
                    "managed-active-lifecycle-attention", group["action_reasons"]
                )

    def test_terminal_managed_lifecycle_drift_is_hygiene_and_explained(self) -> None:
        owner = "operator:managed-drift"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-drift",
                            "/home/alex/repos/.worktrees/managed-drift",
                            lifecycle_state="managed_lifecycle_drift",
                            binding_owner=owner,
                            binding_phase="archived",
                            binding_consistent=False,
                            drift_reasons=[
                                "archived-binding-without-matching-open-archive"
                            ],
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["work_class"], "hygiene")
        self.assertIn("managed-lifecycle-drift", group["action_reasons"])
        self.assertIn(
            "archived-binding-without-matching-open-archive",
            group["action_reasons"],
        )

    def test_terminal_managed_lifecycle_drift_with_process_remains_blocking(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-drift-live",
                            "/home/alex/repos/.worktrees/managed-drift-live",
                            processes=[{"pid": 42, "command": "python"}],
                            lifecycle_state="managed_lifecycle_drift",
                            binding_owner="operator:managed-drift-live",
                            binding_phase="archived",
                            binding_consistent=False,
                            drift_reasons=["retention-archive-branch-mismatch"],
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("managed-lifecycle-drift", group["action_reasons"])

    def test_terminal_managed_lifecycle_drift_with_live_lease_remains_blocking(self) -> None:
        owner = "operator:managed-drift-lease"
        path = "/home/alex/repos/.worktrees/managed-drift-lease"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-drift-lease",
                            path,
                            owner_ids=[owner],
                            lifecycle_state="managed_lifecycle_drift",
                            binding_owner=owner,
                            binding_phase="archived",
                            binding_consistent=False,
                            drift_reasons=["retention-archive-branch-mismatch"],
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("managed-lifecycle-drift", group["action_reasons"])

    def test_inconsistent_binding_does_not_establish_owner_authority(self) -> None:
        claimed_owner = "operator:claimed-by-drift"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-drift-owner",
                            "/home/alex/repos/.worktrees/managed-drift-owner",
                            lifecycle_state="managed_lifecycle_drift",
                            binding_owner=claimed_owner,
                            binding_phase="active",
                            binding_consistent=False,
                            drift_reasons=["binding-retention-owner-mismatch"],
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], "checkout:managed-drift-owner")
        self.assertEqual(group["binding_status"], "checkout-bound")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertEqual(group["work_class"], "operational")
        self.assertFalse(
            any(
                ref.get("source") == "checkout-lifecycle-binding"
                for ref in group["authority_refs"]
            )
        )
        drift_ref = next(
            ref
            for ref in group["heuristic_refs"]
            if ref.get("kind") == "checkout-lifecycle-binding-drift"
        )
        self.assertEqual(drift_ref["owner_id"], claimed_owner)
        self.assertFalse(drift_ref["authority"])

    def test_binding_decision_must_match_lifecycle_binding(self) -> None:
        record = checkout(
            "binding-envelope-mismatch",
            "/home/alex/repos/.worktrees/binding-envelope-mismatch",
            binding_owner="operator:binding-envelope",
            binding_phase="active",
            retention_active=True,
        )
        record["lifecycle_decision"]["binding_present"] = False
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError,
            "binding presence disagrees",
        ):
            project(
                checkout_payloads=[
                    {"repository": REPOSITORY, "worktrees": [record]}
                ]
            )

    def test_binding_phase_cannot_be_synthesized_without_binding(self) -> None:
        record = checkout(
            "synthetic-terminal-binding",
            "/home/alex/repos/.worktrees/synthetic-terminal-binding",
        )
        record["lifecycle_decision"]["binding_phase"] = "archived"
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError,
            "binding phase requires",
        ):
            project(
                checkout_payloads=[
                    {"repository": REPOSITORY, "worktrees": [record]}
                ]
            )

    def test_dirty_managed_drift_remains_blocking_despite_exact_live_lease(self) -> None:
        owner = "operator:dirty-managed-drift"
        path = "/home/alex/repos/.worktrees/dirty-managed-drift"
        result = project(
            resources_payload={
                "leases": [lease(owner, f"path:{path}")],
                "count": 1,
                "truncated": False,
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "dirty-managed-drift",
                            path,
                            dirty=True,
                            owner_ids=[owner],
                            binding_owner=owner,
                            binding_phase="active",
                            binding_consistent=False,
                            drift_reasons=["binding-retention-owner-mismatch"],
                        )
                    ],
                }
            ],
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("managed-lifecycle-drift", group["action_reasons"])
        self.assertIn("binding-retention-owner-mismatch", group["action_reasons"])

    def test_archived_cleanup_candidate_is_closed_not_cleaned_without_task(self) -> None:
        owner = "operator:archived-cleanup"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "archived-cleanup",
                            "/home/alex/repos/.worktrees/archived-cleanup",
                            cleanup_candidate=True,
                            lifecycle_state="cleanup_candidate",
                            binding_owner=owner,
                            binding_phase="archived",
                            binding_consistent=True,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["convergence_stage"], "closed-not-cleaned")
        self.assertTrue(result["convergence_summary"]["finishable_chain_prioritized"])

    def test_completed_retained_checkout_is_descriptive_not_finishable_without_cleanup_candidate(self) -> None:
        owner = "operator:managed-terminal"
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "managed-terminal",
                            "/home/alex/repos/.worktrees/managed-terminal",
                            lifecycle_state="completed_retained",
                            binding_owner=owner,
                            binding_phase="completed_retained",
                            binding_consistent=True,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "terminal_archived")
        self.assertIn("closed-not-cleaned", group["action_reasons"])
        self.assertEqual(group["convergence_stage"], "closed-not-cleaned")
        self.assertEqual(
            group["next_convergence_action"],
            "verify authoritative cleanup eligibility before lifecycle action",
        )
        summary = result["convergence_summary"]
        self.assertFalse(summary["finishable_chain_prioritized"])
        self.assertEqual(summary["cleanup_ready_closed_not_cleaned_count"], 0)

    def test_mixed_sources_paginate_beyond_one_thousand_groups(self) -> None:
        other = "/home/alex/repos/bureau"
        tasks = [task(f"item{i}") for i in range(2)]
        inputs = dict(
            tasks_payload={"tasks": tasks, "pagination": {"has_more": False}},
            repository_filters=[REPOSITORY, other],
            checkout_payloads=[
                {"repository": repo, "worktrees": [
                    checkout(f"tree{i}", f"{repo}/tree{i}", dirty=True)
                    for i in range(base, base + 500)
                ]} for repo, base in ((REPOSITORY, 0), (other, 500))
            ],
            resources_payload={"leases": [lease("task:item0", "path:/tmp/bound")]},
            limit=50,
        )
        page = project(**inputs)
        self.assertEqual(page["total_projected"], 1002)
        seen = []
        for _ in range(21):
            seen.extend(item["work_id"] for item in page["work"])
            if not page["pagination"]["has_more"]:
                break
            page = project(**inputs, cursor=page["pagination"]["next_cursor"])
        self.assertFalse(page["pagination"]["has_more"])
        self.assertEqual(len(seen), 1002)
        self.assertEqual(len(set(seen)), 1002)
        self.assertIn("task:item0", seen)
        inputs["checkout_payloads"][1]["worktrees"].append(checkout("extra", "/tmp/extra", dirty=True))
        self.assertEqual(project(**inputs)["total_projected"], 1003)
        # Keep both the per-repository and aggregate limits independently enforced.
        rows = inputs["checkout_payloads"][0]["worktrees"]
        rows.extend(rows)
        inputs["checkout_payloads"][1]["worktrees"] = rows
        for repo in ["/tmp/third", "/tmp/fourth"]:
            inputs["repository_filters"].append(repo)
            inputs["checkout_payloads"].append({"repository": repo, "worktrees": rows})
        inputs["checkout_payloads"][-1]["worktrees"] = rows[:1]
        with self.assertRaisesRegex(current_work.CurrentWorkProjectionError, "combined worktrees"):
            project(**inputs)

    def test_pagination_is_snapshot_bound_and_deterministic(self) -> None:
        tasks = [task("task1", updated=30), task("task2", updated=20)]
        first = project(
            tasks_payload={"tasks": tasks, "pagination": {"has_more": False}},
            limit=1,
        )
        self.assertTrue(first["pagination"]["has_more"])
        second = project(
            tasks_payload={"tasks": tasks, "pagination": {"has_more": False}},
            generated_at_unix=101,
            limit=1,
            cursor=first["pagination"]["next_cursor"],
        )
        self.assertEqual(first["snapshot_sha256"], second["snapshot_sha256"])
        self.assertEqual(first["work"][0]["observation"]["observed_at_unix"], 100)
        self.assertEqual(second["work"][0]["observation"]["observed_at_unix"], 101)
        self.assertNotEqual(first["work"][0]["work_id"], second["work"][0]["work_id"])
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError, "another live snapshot"
        ):
            project(
                tasks_payload={
                    "tasks": [task("task1", updated=31), task("task2", updated=20)],
                    "pagination": {"has_more": False},
                },
                limit=1,
                cursor=first["pagination"]["next_cursor"],
            )

    def test_repository_filter_is_required_and_enforced(self) -> None:
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError, "between 1 and"
        ):
            project(repository_filters=[])
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError, "outside repository_filters"
        ):
            project(
                checkout_payloads=[
                    {"repository": "/other/repo", "worktrees": []}
                ]
            )

    def test_repository_filters_do_not_claim_global_source_scope(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("global-task", cwd="/home/alex/repos/other")],
                "pagination": {"has_more": False},
            }
        )

        self.assertEqual(result["work"][0]["work_id"], "task:global-task")
        scope = result["scope_contract"]
        self.assertEqual(scope["kind"], "mixed_global_and_repository_filtered")
        self.assertIn("tasks", scope["global_sources"])
        self.assertIn("attention", scope["global_sources"])
        self.assertIn("checkouts", scope["repository_filtered_sources"])
        self.assertIn(
            "checkout_binding_reconciliation", scope["repository_filtered_sources"]
        )
        self.assertFalse(scope["repository_scoped_aggregates"])
        self.assertTrue(scope["aggregates_depend_on_repository_filters"])
        self.assertIn("attach to global work groups", scope["filter_propagation"])
        self.assertEqual(result["total_projected_scope"], current_work.MIXED_SOURCE_SCOPE)
        self.assertEqual(result["source_counts_scope"], current_work.MIXED_SOURCE_SCOPE)
        self.assertEqual(
            result["convergence_summary_scope"], current_work.MIXED_SOURCE_SCOPE
        )
        self.assertEqual(
            result["unbound_physical_scope"], current_work.MIXED_SOURCE_SCOPE
        )
        self.assertEqual(
            result["recommended_next_action_scope"], current_work.MIXED_SOURCE_SCOPE
        )
        self.assertEqual(
            result["next_convergence_action_scope"], current_work.MIXED_SOURCE_SCOPE
        )
        self.assertTrue(
            any("repository filters apply only" in item for item in result["scope_notes"])
        )
        self.assertFalse(
            any("repository filters apply only" in item for item in result["warnings"])
        )
        self.assertTrue(
            any("repository-scoped total_projected" in item for item in result["does_not_establish"])
        )
        self.assertTrue(
            any("filter-invariant" in item for item in result["does_not_establish"])
        )

    def test_scope_source_enumeration_matches_collected_source_contract(self) -> None:
        result = project()
        scope = result["scope_contract"]
        global_sources = set(scope["global_sources"])
        filtered_sources = set(scope["repository_filtered_sources"])
        self.assertFalse(global_sources & filtered_sources)
        self.assertEqual(
            global_sources | filtered_sources,
            set(result["source_truncation"]) - {"source_errors"},
        )

    def test_repository_filter_can_change_globally_sourced_task_projection(self) -> None:
        other_repo = "/home/alex/repos/other"
        checkout_path = "/home/alex/repos/.worktrees/filter-propagation"
        task_payload = {
            "tasks": [
                task(
                    "global-propagation",
                    state="running",
                    cwd="/home/alex/global",
                    resource_keys=[f"path:{checkout_path}"],
                )
            ],
            "pagination": {"has_more": False},
        }
        narrow = project(
            tasks_payload=task_payload,
            repository_filters=[REPOSITORY],
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": []}],
        )
        broad = project(
            tasks_payload=task_payload,
            repository_filters=[REPOSITORY, other_repo],
            checkout_payloads=[
                {"repository": REPOSITORY, "worktrees": []},
                {
                    "repository": other_repo,
                    "worktrees": [
                        checkout(
                            "filter-propagation",
                            checkout_path,
                            dirty=True,
                            blocking=True,
                        )
                    ],
                },
            ],
        )
        narrow_group = next(
            item for item in narrow["work"]
            if item["work_id"] == "task:global-propagation"
        )
        broad_group = next(
            item for item in broad["work"]
            if item["work_id"] == "task:global-propagation"
        )
        self.assertEqual(narrow_group["projection_state"], "active")
        self.assertFalse(narrow_group["action_required"])
        self.assertEqual(broad_group["projection_state"], "blocking")
        self.assertTrue(broad_group["action_required"])
        self.assertIn("dirty-checkout-resource-overlap", broad_group["action_reasons"])

    def test_repository_filter_can_change_unbound_physical_classification(self) -> None:
        workspace = "filter-propagation"
        other_repo = "/home/alex/repos/other"
        checkout_path = "/home/alex/repos/.worktrees/filter-physical-propagation"
        tmux_payload = {
            "returncode": 0,
            "stdout": f"{workspace}\t1\t0\t80\n",
        }
        narrow = project(
            repository_filters=[REPOSITORY],
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": []}],
            tmux_payload=tmux_payload,
        )
        broad = project(
            repository_filters=[REPOSITORY, other_repo],
            checkout_payloads=[
                {"repository": REPOSITORY, "worktrees": []},
                {
                    "repository": other_repo,
                    "worktrees": [
                        checkout(
                            "filter-physical-propagation",
                            checkout_path,
                            lifecycle_state="retained",
                            binding_owner=f"agent-workspace:{workspace}",
                            binding_phase="active",
                            retention_active=True,
                        )
                    ],
                },
            ],
            tmux_payload=tmux_payload,
        )

        self.assertEqual(narrow["unbound_physical"]["tmux_total_unbound"], 1)
        self.assertEqual(broad["unbound_physical"]["tmux_total_unbound"], 0)
        self.assertEqual(
            narrow["unbound_physical_scope"], current_work.MIXED_SOURCE_SCOPE
        )
        self.assertEqual(
            broad["unbound_physical_scope"], current_work.MIXED_SOURCE_SCOPE
        )
        self.assertIn(
            "physical observations are classified as unbound",
            broad["scope_contract"]["filter_propagation"],
        )

    def test_truncation_and_source_errors_are_visible(self) -> None:
        result = project(
            tasks_payload={"tasks": [], "pagination": {"has_more": True}},
            resources_payload={"leases": [], "count": 2, "truncated": False},
            browser_payload={"workers": [], "has_more": True},
            source_errors=[{"source": "checkout", "error": "unavailable"}],
        )
        self.assertTrue(result["source_truncation"]["tasks"])
        self.assertTrue(result["source_truncation"]["resources"])
        self.assertTrue(result["source_truncation"]["browser_workers"])
        self.assertEqual(result["source_errors"][0]["source"], "checkout")
        self.assertIn("truncated", result["warnings"][0])

    def test_malformed_physical_records_are_visible_not_fatal(self) -> None:
        result = project(
            tmux_payload={"returncode": 0, "stdout": "broken\n"},
            process_payload={"returncode": 0, "lines": ["bad process"]},
        )
        sources = {item["source"] for item in result["source_errors"]}
        self.assertEqual(sources, {"tmux", "processes"})
        self.assertEqual(result["count"], 0)

    def test_pagination_ignores_process_elapsed_time_but_preserves_it_in_output(self) -> None:
        tasks = [task("task-a", updated=20), task("task-b", updated=10)]
        first = project(
            tasks_payload={"tasks": tasks, "pagination": {"has_more": False}},
            process_payload={
                "returncode": 0,
                "lines": ["123 1 S 10 codex codex exec"],
            },
            limit=1,
        )
        self.assertTrue(first["pagination"]["has_more"])
        self.assertEqual(first["unbound_physical"]["processes"][0]["elapsed_seconds"], 10)
        second = project(
            tasks_payload={"tasks": tasks, "pagination": {"has_more": False}},
            process_payload={
                "returncode": 0,
                "lines": ["123 1 R 11 codex codex exec"],
            },
            generated_at_unix=101,
            limit=1,
            cursor=first["pagination"]["next_cursor"],
        )
        self.assertEqual(first["snapshot_sha256"], second["snapshot_sha256"])
        self.assertEqual(second["unbound_physical"]["processes"][0]["elapsed_seconds"], 11)

    def test_invalid_source_shapes_fail_closed(self) -> None:
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError, "pagination must be an object"
        ):
            project(tasks_payload={"tasks": [], "pagination": []})
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError, "resources.count"
        ):
            project(resources_payload={"leases": [], "count": "many"})
        with self.assertRaisesRegex(
            current_work.CurrentWorkProjectionError, "entry_count"
        ):
            project(
                checkout_payloads=[
                    {
                        "repository": REPOSITORY,
                        "worktrees": [
                            {
                                **checkout("bad-count", "/tmp/bad"),
                                "status": {"dirty": False, "entry_count": "one"},
                            }
                        ],
                    }
                ]
            )

    def test_output_declares_non_authoritative_boundary(self) -> None:
        result = project()
        boundaries = " ".join(result["does_not_establish"])
        self.assertIn("new task", boundaries)
        self.assertIn("permission to stop", boundaries)
        self.assertEqual(result["recommended_next_action"], "none")


    def test_closed_attention_is_archived_from_current_but_visible_in_history(self) -> None:
        task_payload = {
            "tasks": [task("closed1", "failed")],
            "pagination": {"has_more": False},
        }
        attention_payload = {
            "records": [attention("closed1", "decision_closed", decision="closed")],
            "pagination": {"has_more": False},
        }
        current = project(tasks_payload=task_payload, attention_payload=attention_payload)
        history = project(
            tasks_payload=task_payload,
            attention_payload=attention_payload,
            view="history",
        )
        self.assertEqual(current["total_projected"], 0)
        self.assertEqual(history["total_projected"], 1)
        self.assertEqual(history["work"][0]["projection_state"], "terminal_archived")
        self.assertIn("attention:decision_closed", history["work"][0]["source_states"])

    def test_deferred_attention_is_resumable(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("defer1", "failed")],
                "pagination": {"has_more": False},
            },
            attention_payload={
                "records": [attention("defer1", "decision_deferred", decision="deferred")],
                "pagination": {"has_more": False},
            },
        )
        self.assertEqual(result["state_counts"]["resumable"], 1)
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "resumable")
        self.assertIn("attention-decision_deferred", group["action_reasons"])

    def test_task_typed_lease_remains_task_bound_when_task_sources_are_empty(self) -> None:
        task_id = "outside-bounded-task-window"
        result = project(
            resources_payload={
                "leases": [lease(f"task:{task_id}", f"path:/tmp/{task_id}")],
                "count": 1,
                "truncated": False,
            },
            tasks_payload={"tasks": [], "pagination": {"has_more": True}},
            attention_payload={"records": [], "pagination": {"has_more": True}},
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["binding"]["kind"], "task")
        self.assertEqual(group["binding_status"], "lease-bound")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("task-lifecycle-unresolved-for-live-lease", group["action_reasons"])
        self.assertEqual(group["observation"]["completeness"], "partial")
        self.assertEqual(
            result["total_projected_scope"], current_work.MIXED_SOURCE_SCOPE
        )
        self.assertEqual(
            result["state_counts_scope"], current_work.MIXED_SOURCE_SCOPE
        )

    def test_archived_attention_with_live_task_lease_is_blocking(self) -> None:
        task_id = "closed-live-lease"
        result = project(
            attention_payload={
                "records": [attention(task_id, "decision_closed", state="failed", decision="closed")],
                "pagination": {"has_more": False},
            },
            resources_payload={
                "leases": [lease(f"task:{task_id}", f"path:/tmp/{task_id}")],
                "count": 1,
                "truncated": False,
            },
        )
        self.assertEqual(result["total_projected"], 1)
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("archived-attention-with-live-surfaces", group["action_reasons"])

    def test_orphaned_terminal_actionable_attention_is_history_only(self) -> None:
        task_id = "actionable-terminal"
        attention_payload = {
            "records": [attention(task_id, "actionable", state="failed")],
            "pagination": {"has_more": False},
        }

        current = project(attention_payload=attention_payload)
        history = project(attention_payload=attention_payload, view="history")

        self.assertEqual(current["total_projected"], 0)
        self.assertEqual(current["recommended_next_action"], "none")
        self.assertEqual(history["total_projected"], 1)
        group = history["work"][0]
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertEqual(group["convergence_stage"], "hygiene")
        self.assertTrue(group["action_required"])
        self.assertIn("attention-actionable", group["action_reasons"])
        self.assertEqual(
            group["next_convergence_action"],
            "review actionable attention without blocking independent work",
        )

    def test_active_task_actionable_attention_stays_active(self) -> None:
        task_id = "actionable-active"
        result = project(
            tasks_payload={
                "tasks": [task(task_id, "running")],
                "pagination": {"has_more": False},
            },
            attention_payload={
                "records": [attention(task_id, "actionable", state="running")],
                "pagination": {"has_more": False},
            },
        )
        self.assertEqual(result["state_counts"]["blocking"], 0)
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "active")
        self.assertTrue(group["action_required"])
        self.assertIn("attention-actionable", group["action_reasons"])

    def test_interrupted_actionable_attention_remains_resumable(self) -> None:
        task_id = "actionable-interrupted"
        result = project(
            attention_payload={
                "records": [attention(task_id, "actionable", state="interrupted")],
                "pagination": {"has_more": False},
            },
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "resumable")
        self.assertTrue(group["action_required"])
        self.assertIn("attention-actionable", group["action_reasons"])
        self.assertIn("task-interrupted", group["action_reasons"])

    def test_outcome_unknown_attention_remains_blocking(self) -> None:
        task_id = "attention-outcome-unknown"
        result = project(
            attention_payload={
                "records": [attention(task_id, "outcome_unknown", state="failed")],
                "pagination": {"has_more": False},
            },
        )
        group = result["work"][0]
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("attention-outcome_unknown", group["action_reasons"])

    def test_attention_only_invalid_evidence_stays_blocking_in_current(self) -> None:
        task_id = "attention-invalid-orphan"
        result = project(
            attention_payload={
                "records": [attention(task_id, "invalid_evidence", state="failed")],
                "pagination": {"has_more": False},
            },
        )

        self.assertEqual(result["total_projected"], 1)
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn("attention-invalid_evidence", group["action_reasons"])

    def test_truncated_attention_page_fails_visible_without_refill_proof(self) -> None:
        task_id = "attention-page-incomplete"
        result = project(
            attention_payload={
                "records": [attention(task_id, "actionable", state="failed")],
                "pagination": {"has_more": True},
            },
        )

        self.assertEqual(result["total_projected"], 1)
        self.assertTrue(result["source_truncation"]["attention"])
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "hygiene")

    def test_current_work_filtered_attention_is_not_suppressed_again(self) -> None:
        task_id = "attention-refill-safe"
        result = project(
            attention_payload={
                "records": [attention(task_id, "actionable", state="failed")],
                "pagination": {"has_more": False},
                "current_work_orphan_filter_safe": True,
            },
        )

        self.assertEqual(result["total_projected"], 1)
        self.assertEqual(result["work"][0]["work_id"], f"task:{task_id}")

    def test_attention_only_task_stays_current_when_task_absence_is_unproven(self) -> None:
        task_id = "attention-task-window-incomplete"
        result = project(
            tasks_payload={"tasks": [], "pagination": {"has_more": True}},
            attention_payload={
                "records": [attention(task_id, "actionable", state="failed")],
                "pagination": {"has_more": False},
            },
        )

        self.assertEqual(result["total_projected"], 1)
        self.assertTrue(result["source_truncation"]["tasks"])
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertTrue(group["action_required"])
        self.assertEqual(group["observation"]["completeness"], "partial")

    def test_attention_only_task_stays_current_when_checkout_presence_is_unproven(self) -> None:
        task_id = "attention-checkout-window-incomplete"
        result = project(
            attention_payload={
                "records": [attention(task_id, "actionable", state="failed")],
                "pagination": {"has_more": False},
            },
            reconciliation_payload={
                "bindings": [],
                "pagination": {"has_more": True},
                "total_count": 0,
            },
        )

        self.assertEqual(result["total_projected"], 1)
        self.assertTrue(
            result["source_truncation"]["checkout_binding_reconciliation"]
        )
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "hygiene")
        self.assertTrue(group["action_required"])

    def test_attention_only_task_with_exact_checkout_presence_stays_blocking(self) -> None:
        task_id = "attention-checkout-task"
        result = project(
            attention_payload={
                "records": [attention(task_id, "actionable", state="failed")],
                "pagination": {"has_more": False},
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [],
                    "truncated": True,
                }
            ],
            reconciliation_payload={
                "bindings": [],
                "pagination": {"has_more": True},
                "task_checkout_presence": {task_id: ["checkout-hidden"]},
                "task_checkout_presence_complete": True,
            },
        )

        self.assertEqual(result["total_projected"], 1)
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertIn(
            "task-lifecycle-unresolved-for-live-checkout",
            group["action_reasons"],
        )
        self.assertTrue(
            any(
                ref.get("source") == "checkout-lifecycle-presence"
                and ref.get("checkout_key") == "checkout-hidden"
                for ref in group["authority_refs"]
            )
        )

    def test_attention_only_terminal_task_absorbs_task_owned_live_lease(self) -> None:
        task_id = "attention-lease-task"
        result = project(
            attention_payload={
                "records": [attention(task_id, "actionable", state="failed")],
                "pagination": {"has_more": False},
            },
            resources_payload={
                "leases": [lease(f"task:{task_id}", f"path:/tmp/{task_id}")],
                "count": 1,
                "truncated": False,
            },
        )
        self.assertEqual(result["total_projected"], 1)
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"task:{task_id}")
        self.assertEqual(group["projection_state"], "blocking")
        self.assertEqual(group["lease_summary"]["count"], 1)
        self.assertIn("attention-actionable", group["action_reasons"])

    def test_many_child_leases_keep_exact_aggregate_and_bounded_sample(self) -> None:
        owner = "operator:many-children"
        leases = [
            lease(owner, f"path:/tmp/current-work/{index}", updated=100 + index)
            for index in range(120)
        ]
        result = project(
            resources_payload={
                "leases": leases,
                "count": len(leases),
                "truncated": False,
            }
        )
        self.assertEqual(result["total_projected"], 1)
        group = result["work"][0]
        self.assertEqual(group["work_id"], f"operation:{owner}")
        self.assertEqual(group["lease_summary"]["count"], 120)
        self.assertEqual(group["lease_summary"]["resource_classes"], {"path": 120})
        self.assertEqual(len(group["lease_refs"]), current_work.MAX_EVIDENCE)
        self.assertTrue(group["lease_summary"]["sample_truncated"])
        self.assertEqual(group["surface_counts"]["leases"], 120)

    def test_shared_repository_leases_stay_separate_by_explicit_owner(self) -> None:
        first_owner = "operator:first-operation"
        second_owner = "operator:second-operation"
        result = project(
            resources_payload={
                "leases": [
                    lease(first_owner, f"repo:{REPOSITORY}:operation:first"),
                    lease(second_owner, f"repo:{REPOSITORY}:operation:second"),
                ],
                "count": 2,
                "truncated": False,
            }
        )
        groups = {item["work_id"]: item for item in result["work"]}
        self.assertEqual(
            set(groups),
            {f"operation:{first_owner}", f"operation:{second_owner}"},
        )
        self.assertEqual(groups[f"operation:{first_owner}"]["lease_summary"]["count"], 1)
        self.assertEqual(groups[f"operation:{second_owner}"]["lease_summary"]["count"], 1)
        self.assertEqual(
            groups[f"operation:{first_owner}"]["explicit_bindings"][0]["kind"],
            "operation",
        )

    def test_task_proximity_is_heuristic_and_never_checkout_authority(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("near1"), task("near2")],
                "pagination": {"has_more": False},
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "heuristic-one",
                            REPOSITORY,
                            task_ids=["near1", "near2"],
                            blocking=True,
                        )
                    ],
                }
            ],
        )
        checkout_group = next(item for item in result["work"] if item["checkout_refs"])
        self.assertEqual(checkout_group["work_id"], "checkout:heuristic-one")
        self.assertEqual(checkout_group["binding_status"], "checkout-bound")
        self.assertEqual(
            {ref["candidate_work_id"] for ref in checkout_group["heuristic_refs"]},
            {"task:near1", "task:near2"},
        )
        self.assertFalse(
            any(ref.get("source") == "task-ledger" for ref in checkout_group["authority_refs"])
        )
        self.assertIn("heuristic-relations-present", checkout_group["observation"]["uncertainty"]["reasons"])

    def test_source_truncation_marks_each_group_partial_with_uncertainty(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("partial1")],
                "pagination": {"has_more": True},
            },
            source_errors=[{"source": "tasks", "error": "unavailable"}],
        )
        group = result["work"][0]
        self.assertEqual(group["observation"]["completeness"], "partial")
        self.assertEqual(group["observation"]["uncertainty"]["level"], "medium")
        reasons = group["observation"]["uncertainty"]["reasons"]
        self.assertTrue(any(reason.startswith("truncated-sources:") for reason in reasons))
        self.assertIn("source-errors:tasks", reasons)

    def test_checkout_exposes_exact_path_and_branch_bindings_for_drilldown(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "bound-path-branch",
                            "/home/alex/repos/.worktrees/bound-path-branch",
                            dirty=True,
                        )
                    ],
                }
            ]
        )
        group = result["work"][0]
        binding_kinds = {item["kind"] for item in group["explicit_bindings"]}
        self.assertEqual(binding_kinds, {"path", "branch"})
        self.assertEqual(
            group["drill_down_refs"][0],
            {"surface": "grabowski_checkout_inventory", "repository": REPOSITORY},
        )

    def test_convergence_recommendation_prioritizes_finishable_chains(self) -> None:
        # Construct a project with a closed-not-cleaned work group (terminal task with live surfaces/cleanup candidate)
        result = project(
            tasks_payload={
                "tasks": [task("t-done", state="completed", updated=50)],
                "pagination": {"has_more": False},
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "chk-candidate",
                            "/home/alex/repos/.worktrees/chk-candidate",
                            cleanup_candidate=True,
                            owner_ids=["task:t-done"],
                        )
                    ],
                }
            ],
        )
        self.assertIn("next_convergence_action", result)
        self.assertIn("reconcile terminal worktree hygiene and safe lifecycle reconciliation", result["next_convergence_action"])
        self.assertEqual(result["convergence_summary"]["primary_stage"], "closed-not-cleaned")
        self.assertTrue(result["convergence_summary"]["finishable_chain_prioritized"])
        self.assertEqual(result["convergence_summary"]["closed_not_cleaned_count"], 1)

    def test_generic_active_group_with_cleanup_candidate_is_not_closed_cleaned(self) -> None:
        result = project(
            tasks_payload={
                "tasks": [task("t-running", state="running", updated=50)],
                "pagination": {"has_more": False},
            },
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "chk-candidate",
                            "/home/alex/repos/.worktrees/chk-candidate",
                            cleanup_candidate=True,
                            task_ids=["t-running"],
                        )
                    ],
                }
            ],
        )
        # Active operative work outranks hygiene cleanup inventory.
        self.assertEqual(result["work"][0]["work_id"], "task:t-running")
        self.assertEqual(result["convergence_summary"]["primary_stage"], "active")
        self.assertEqual(result["convergence_summary"]["closed_not_cleaned_count"], 0)
        self.assertIn("monitor active work execution", result["next_convergence_action"])


    def test_bound_present_reconciliation_does_not_duplicate_checkout(self) -> None:
        existing = checkout("key-a", "/tmp/work", dirty=True)
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-a",
                        "state": "bound_present",
                        "blocking": False,
                        "reasons": [],
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        self.assertEqual(
            len([row for row in result["work"] if row["binding"]["id"] == "key-a"]),
            1,
        )
        self.assertFalse(
            any(
                item.get("source") == "checkout-binding-reconciliation"
                for item in result["work"][0]["heuristic_refs"]
            )
        )

    def test_archived_cleaned_reconciliation_does_not_project_work(self) -> None:
        result = project(
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-cleaned",
                        "state": "archived_cleaned",
                        "blocking": False,
                        "reasons": [],
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        self.assertEqual(result["count"], 0)

    def test_external_terminal_reconciliation_does_not_project_work(self) -> None:
        result = project(
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-external-terminal",
                        "state": "externally_terminal_missing",
                        "blocking": False,
                        "reasons": [],
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        self.assertEqual(result["count"], 0)

    def test_external_terminal_checkout_is_not_closed_not_cleaned(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "key-external-terminal",
                            "/tmp/external-terminal",
                            lifecycle_state="externally_terminal_missing",
                            binding_owner="operator:test",
                            binding_phase="externally_terminal_missing",
                            binding_consistent=True,
                        )
                    ],
                }
            ],
        )
        self.assertEqual(result["count"], 1)
        row = result["work"][0]
        self.assertEqual(row["projection_state"], "terminal_archived")
        self.assertNotIn("closed-not-cleaned", row["action_reasons"])
        self.assertFalse(row["action_required"])
        self.assertEqual(
            result["convergence_summary"]["primary_stage"],
            "terminal_archived",
        )
        self.assertEqual(
            result["convergence_summary"]["closed_not_cleaned_count"],
            0,
        )

    def test_completed_retained_checkout_without_cleanup_candidate_is_not_finishable(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "key-completed-retained",
                            "/tmp/completed-retained",
                            lifecycle_state="retained",
                            binding_owner="operator:test",
                            binding_phase="completed_retained",
                            binding_consistent=True,
                            cleanup_candidate=False,
                        )
                    ],
                }
            ],
        )
        self.assertEqual(result["count"], 1)
        row = result["work"][0]
        self.assertEqual(row["projection_state"], "terminal_archived")
        self.assertIn("closed-not-cleaned", row["action_reasons"])
        self.assertEqual(row["convergence_stage"], "closed-not-cleaned")
        self.assertEqual(
            row["next_convergence_action"],
            "verify authoritative cleanup eligibility before lifecycle action",
        )
        summary = result["convergence_summary"]
        self.assertFalse(summary["finishable_chain_prioritized"])
        self.assertEqual(summary["closed_not_cleaned_count"], 1)
        self.assertEqual(summary["cleanup_ready_closed_not_cleaned_count"], 0)

    def test_completed_retained_cleanup_candidate_is_finishable(self) -> None:
        result = project(
            checkout_payloads=[
                {
                    "repository": REPOSITORY,
                    "worktrees": [
                        checkout(
                            "key-completed-retained-ready",
                            "/tmp/completed-retained-ready",
                            lifecycle_state="retained",
                            binding_owner="operator:test",
                            binding_phase="completed_retained",
                            binding_consistent=True,
                            cleanup_candidate=True,
                        )
                    ],
                }
            ],
        )
        self.assertEqual(result["count"], 1)
        row = result["work"][0]
        self.assertEqual(row["projection_state"], "hygiene")
        self.assertIn("cleanup-candidate-ready", row["action_reasons"])
        self.assertEqual(row["convergence_stage"], "closed-not-cleaned")
        self.assertEqual(
            row["next_convergence_action"],
            "reconcile terminal worktree hygiene and safe lifecycle reconciliation",
        )
        summary = result["convergence_summary"]
        self.assertTrue(summary["finishable_chain_prioritized"])
        self.assertEqual(summary["closed_not_cleaned_count"], 1)
        self.assertEqual(summary["cleanup_ready_closed_not_cleaned_count"], 1)

    def test_orphaned_binding_projects_one_hygiene_current_work_group(self) -> None:
        authority_blocker = {
            "schema_version": 1,
            "source_kind": "automation",
            "source_id": "frontier-20260806",
            "state": "orphaned_binding",
            "blocker_code": "automation-terminal-evidence-contract-required",
            "authority": "immutable_automation_terminal_evidence",
            "permitted_repair_paths": ["source_terminal_evidence"],
            "safe_repair_condition": "Bind immutable terminal evidence and rerun reconciliation.",
            "does_not_establish": ["source_terminality", "permission_to_repair"],
        }
        result = project(
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-orphan",
                        "state": "orphaned_binding",
                        "blocking": True,
                        "reasons": ["binding-has-no-current-git-worktree-record"],
                        "binding_identity": {"checkout_key": "key-orphan"},
                        "worktree_identity": None,
                        "evidence": {
                            "owner_id": "operator:test",
                            "source": {
                                "kind": "automation",
                                "id": "frontier-20260806",
                            },
                        },
                        "authority_blocker": authority_blocker,
                        "recommended_next_step": "inspect_git_and_binding_history_without_mutation",
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        self.assertEqual(result["count"], 1)
        row = result["work"][0]
        self.assertEqual(row["work_id"], "checkout-binding:key-orphan")
        self.assertEqual(row["binding_status"], "unbound")
        self.assertEqual(row["projection_state"], "hygiene")
        self.assertEqual(row["work_class"], "hygiene")
        self.assertIn("checkout-binding-orphaned_binding", row["action_reasons"])
        self.assertIn(
            "checkout_binding_reconciliation",
            row["observation"]["relevant_sources"],
        )
        reconciliation_ref = next(
            ref
            for ref in row["heuristic_refs"]
            if ref["source"] == "checkout-binding-reconciliation"
        )
        self.assertEqual(
            reconciliation_ref["authority_blocker"],
            authority_blocker,
        )

    def test_automation_reconciliation_requires_valid_authority_blocker(self) -> None:
        with self.assertRaises(
            current_work.CurrentWorkProjectionError,
            msg="automation reconciliation must not silently lose authority requirements",
        ):
            project(
                reconciliation_payload={
                    "bindings": [
                        {
                            "checkout_key": "key-automation",
                            "state": "orphaned_binding",
                            "blocking": True,
                            "reasons": ["binding-has-no-current-git-worktree-record"],
                            "binding_identity": {"checkout_key": "key-automation"},
                            "worktree_identity": None,
                            "evidence": {
                                "source": {
                                    "kind": "automation",
                                    "id": "frontier-20260806",
                                }
                            },
                            "recommended_next_step": "inspect_git_and_binding_history_without_mutation",
                        }
                    ],
                    "pagination": {"has_more": False},
                },
            )

    def test_binding_drift_attaches_to_existing_checkout_without_duplicate(self) -> None:
        existing = checkout("key-a", "/tmp/work", dirty=False, lifecycle_state="active")
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-a",
                        "state": "binding_identity_drift",
                        "blocking": True,
                        "reasons": ["checkout-path-mismatch"],
                        "binding_identity": {"checkout_key": "key-a"},
                        "worktree_identity": {"checkout_key": "key-a"},
                        "evidence": {"owner_id": "operator:test"},
                        "recommended_next_step": "reconcile_binding_identity_before_lifecycle_action",
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        matching = [row for row in result["work"] if row["binding"]["id"] == "key-a"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["projection_state"], "blocking")
        self.assertIn("checkout-path-mismatch", matching[0]["action_reasons"])

    def test_terminal_binding_identity_drift_reconciliation_stays_hygiene(self) -> None:
        existing = checkout(
            "key-terminal-drift",
            "/home/alex/repos/.worktrees/key-terminal-drift",
            lifecycle_state="managed_lifecycle_drift",
            binding_owner="operator:terminal-drift",
            binding_phase="completed_retained",
            binding_consistent=False,
            retention_active=True,
            drift_reasons=["binding-retention-owner-mismatch"],
        )
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-terminal-drift",
                        "state": "binding_identity_drift",
                        "blocking": True,
                        "reasons": ["binding-retention-owner-mismatch"],
                        "binding_identity": {"checkout_key": "key-terminal-drift"},
                        "worktree_identity": {"checkout_key": "key-terminal-drift"},
                        "evidence": {"owner_id": "operator:terminal-drift"},
                        "recommended_next_step": "reconcile_binding_identity_before_lifecycle_action",
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        matching = [
            row for row in result["work"]
            if row["binding"]["id"] == "key-terminal-drift"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["projection_state"], "hygiene")
        self.assertEqual(matching[0]["work_class"], "hygiene")
        self.assertIn(
            "checkout-binding-binding_identity_drift",
            matching[0]["action_reasons"],
        )

    def test_expired_active_binding_identity_drift_is_hygiene(self) -> None:
        existing = checkout(
            "key-expired-active-drift",
            "/home/alex/repos/.worktrees/key-expired-active-drift",
            lifecycle_state="managed_lifecycle_drift",
            binding_owner="operator:expired-active-drift",
            binding_phase="active",
            binding_consistent=False,
            retention_active=False,
            retention_until_unix=1,
            drift_reasons=["expected-branch-mismatch"],
        )
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-expired-active-drift",
                        "state": "binding_identity_drift",
                        "blocking": True,
                        "reasons": ["expected-branch-mismatch"],
                        "binding_identity": {"checkout_key": "key-expired-active-drift"},
                        "worktree_identity": {"checkout_key": "key-expired-active-drift"},
                        "evidence": {"owner_id": "operator:expired-active-drift"},
                        "recommended_next_step": "reconcile_binding_identity_before_lifecycle_action",
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        matching = [
            row
            for row in result["work"]
            if row["binding"]["id"] == "key-expired-active-drift"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["projection_state"], "hygiene")
        self.assertEqual(matching[0]["work_class"], "hygiene")
        self.assertIn(
            "checkout-binding-binding_identity_drift",
            matching[0]["action_reasons"],
        )

    def test_retained_active_binding_identity_drift_remains_blocking(self) -> None:
        existing = checkout(
            "key-retained-active-drift",
            "/home/alex/repos/.worktrees/key-retained-active-drift",
            lifecycle_state="managed_lifecycle_drift",
            binding_owner="operator:retained-active-drift",
            binding_phase="active",
            binding_consistent=False,
            retention_active=True,
            retention_until_unix=2000,
            drift_reasons=["expected-branch-mismatch"],
        )
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-retained-active-drift",
                        "state": "binding_identity_drift",
                        "blocking": True,
                        "reasons": ["expected-branch-mismatch"],
                        "binding_identity": {"checkout_key": "key-retained-active-drift"},
                        "worktree_identity": {"checkout_key": "key-retained-active-drift"},
                        "evidence": {"owner_id": "operator:retained-active-drift"},
                        "recommended_next_step": "reconcile_binding_identity_before_lifecycle_action",
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        matching = [
            row
            for row in result["work"]
            if row["binding"]["id"] == "key-retained-active-drift"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["projection_state"], "blocking")
        self.assertEqual(matching[0]["work_class"], "operational")

    def test_dirty_retained_active_binding_identity_drift_is_hygiene_without_live_overlap(self) -> None:
        existing = checkout(
            "key-dirty-retained-active-drift",
            "/home/alex/repos/.worktrees/key-dirty-retained-active-drift",
            dirty=True,
            lifecycle_state="dirty",
            binding_owner="operator:dirty-retained-active-drift",
            binding_phase="active",
            binding_consistent=False,
            retention_active=True,
            retention_until_unix=2000,
            drift_reasons=["expected-branch-mismatch"],
        )
        existing["coordination"]["resource_leases"] = [
            {
                "owner_id": "operator:unrelated-repo-lease",
                "resource_key": f"repo:{REPOSITORY}",
            }
        ]
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-dirty-retained-active-drift",
                        "state": "binding_identity_drift",
                        "blocking": True,
                        "reasons": ["expected-branch-mismatch"],
                        "binding_identity": {"checkout_key": "key-dirty-retained-active-drift"},
                        "worktree_identity": {"checkout_key": "key-dirty-retained-active-drift"},
                        "evidence": {"owner_id": "operator:dirty-retained-active-drift"},
                        "recommended_next_step": "reconcile_binding_identity_before_lifecycle_action",
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        row = next(
            item for item in result["work"]
            if item["binding"]["id"] == "key-dirty-retained-active-drift"
        )
        self.assertEqual(row["projection_state"], "hygiene")
        self.assertEqual(row["work_class"], "hygiene")
        self.assertTrue(row["action_required"])
        self.assertIn("managed-lifecycle-drift", row["action_reasons"])
        self.assertIn("dirty-checkout-visible", row["action_reasons"])
        self.assertIn("checkout-binding-binding_identity_drift", row["action_reasons"])

    def test_historical_reconciliation_does_not_displace_active_work(self) -> None:
        bindings = [
            {
                "checkout_key": f"old-{index}",
                "state": "orphaned_binding",
                "blocking": True,
                "reasons": ["binding-has-no-current-git-worktree-record"],
                "binding_identity": {"checkout_key": f"old-{index}"},
                "worktree_identity": None,
                "evidence": {"owner_id": "operator:historical"},
                "recommended_next_step": "inspect_git_and_binding_history_without_mutation",
            }
            for index in range(8)
        ]
        result = project(
            tasks_payload={
                "tasks": [task("live-task", state="running", updated=100)],
                "pagination": {"has_more": False},
            },
            reconciliation_payload={
                "bindings": bindings,
                "pagination": {"has_more": False},
            },
            limit=3,
        )
        self.assertEqual(result["work"][0]["work_id"], "task:live-task")
        self.assertEqual(result["work"][0]["projection_state"], "active")
        self.assertEqual(result["state_counts"]["blocking"], 0)
        self.assertEqual(result["state_counts"]["hygiene"], 8)
        self.assertEqual(result["convergence_summary"]["hygiene_count"], 8)
        self.assertEqual(result["selection"]["authority_or_physical_bound_count"], 1)
        # No selection inversion: heuristic hygiene never precedes positively bound work.
        seen_heuristic = False
        for group in result["work"]:
            heuristic_only = (
                group["projection_state"] == "hygiene"
                and not group["authority_refs"]
                and group["lease_summary"]["count"] == 0
                and not group["checkout_refs"]
            )
            if heuristic_only:
                seen_heuristic = True
            elif seen_heuristic and (
                group["authority_refs"] or group["lease_summary"]["count"]
            ):
                self.fail("positively bound work appeared after heuristic-only hygiene")

    def test_dirty_expired_active_binding_identity_drift_is_hygiene(self) -> None:
        existing = checkout(
            "key-dirty-expired-active-drift",
            "/home/alex/repos/.worktrees/key-dirty-expired-active-drift",
            dirty=True,
            lifecycle_state="dirty",
            binding_owner="operator:dirty-expired-active-drift",
            binding_phase="active",
            binding_consistent=False,
            retention_active=False,
            retention_until_unix=1,
            drift_reasons=["expected-branch-mismatch"],
        )
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [
                    {
                        "checkout_key": "key-dirty-expired-active-drift",
                        "state": "binding_identity_drift",
                        "blocking": True,
                        "reasons": ["expected-branch-mismatch"],
                        "binding_identity": {"checkout_key": "key-dirty-expired-active-drift"},
                        "worktree_identity": {"checkout_key": "key-dirty-expired-active-drift"},
                        "evidence": {"owner_id": "operator:dirty-expired-active-drift"},
                        "recommended_next_step": "reconcile_binding_identity_before_lifecycle_action",
                    }
                ],
                "pagination": {"has_more": False},
            },
        )
        matching = [
            row
            for row in result["work"]
            if row["binding"]["id"] == "key-dirty-expired-active-drift"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["projection_state"], "hygiene")
        self.assertEqual(matching[0]["work_class"], "hygiene")
        self.assertTrue(matching[0]["action_required"])
        self.assertIn("dirty-checkout-visible", matching[0]["action_reasons"])
        self.assertIn(
            "checkout-binding-binding_identity_drift",
            matching[0]["action_reasons"],
        )

    def test_prunable_missing_expired_active_binding_drift_remains_blocking(self) -> None:
        existing = checkout(
            "key-missing-expired-active-drift",
            "/home/alex/repos/.worktrees/key-missing-expired-active-drift",
            lifecycle_state="prunable_or_missing",
            binding_owner="operator:missing-expired-active-drift",
            binding_phase="active",
            binding_consistent=False,
            retention_active=False,
            retention_until_unix=1,
            drift_reasons=["expected-branch-mismatch"],
        )
        result = project(
            checkout_payloads=[{"repository": REPOSITORY, "worktrees": [existing]}],
            reconciliation_payload={
                "bindings": [{
                    "checkout_key": "key-missing-expired-active-drift",
                    "state": "binding_identity_drift",
                    "blocking": True,
                    "reasons": ["expected-branch-mismatch"],
                    "binding_identity": {"checkout_key": "key-missing-expired-active-drift"},
                    "worktree_identity": {"checkout_key": "key-missing-expired-active-drift"},
                    "evidence": {"owner_id": "operator:missing-expired-active-drift"},
                    "recommended_next_step": "reconcile_binding_identity_before_lifecycle_action",
                }],
                "pagination": {"has_more": False},
            },
        )
        matching = [row for row in result["work"] if row["binding"]["id"] == "key-missing-expired-active-drift"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["projection_state"], "blocking")
        self.assertEqual(matching[0]["work_class"], "operational")


if __name__ == "__main__":
    unittest.main()
