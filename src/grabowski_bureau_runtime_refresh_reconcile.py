"""Bounded operator-side Bureau refresh orchestration.

The checkpoint contains only a pointer to a native intent and executor. All
effect authority, deduplication and terminal evidence remain with the existing
Bureau and Grabowski contracts.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from filelock import FileLock, Timeout

from grabowski_bureau_runtime_refresh_executor import (
    CANONICAL_BUREAU_REFRESH,
    CANONICAL_STATE_ROOT,
    RESERVED_TASK_COMMAND,
    _bureau_payload_digest,
    reserved_executor_intent,
)

CHECKPOINT = Path("/home/alex/.local/state/grabowski/bureau-refresh-reconcile.json")
MCP_URL = "http://127.0.0.1:18181/mcp"
SHA256 = re.compile(r"[0-9a-f]{64}")
SHA40 = re.compile(r"[0-9a-f]{40}")
TASK_ID = re.compile(r"[0-9a-f]{24}")
TASK_UNIT = re.compile(r"grabowski-task-([0-9a-f]{24})-a1\.service")
ACTIVE = {"launching", "running"}
MIN_INTENT_REMAINING_SECONDS = 600
FRESHNESS_SLO_SECONDS = 5400
# Follow the canonical MCP effect classification, not the apparent operation
# name: resource inventory and task logs can perform reconciliation/WAL effects.
TRANSPORT_GATED_TOOLS = {
    "grabowski_resource_list",
    "grabowski_task_start",
    "grabowski_task_status",
    "grabowski_task_logs",
    "grabowski_runtime_refresh_lease_release",
}


class ReconcileError(RuntimeError):
    """No further runtime effect is safe without current evidence."""


class LaunchNotAdmitted(ReconcileError):
    """The target invocation demonstrably never crossed its effect boundary."""


class NativePrelaunchDenied(LaunchNotAdmitted):
    """A fresh, exact server response proves this invocation did not dispatch."""

    def __init__(self, reason_code: str):
        super().__init__(reason_code)
        self.reason_code = reason_code


def digest(value: Any, pattern: re.Pattern[str] = SHA256) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ReconcileError("invalid native identity")
    return value


def standby(commit: Any) -> str:
    return "BUREAU-RUNTIME-REFRESH-STANDBY-" + digest(commit, SHA40)[:12].upper()


def native_json(path: Path, field: str) -> dict[str, Any]:
    # The native effects themselves independently authenticate these receipts.
    # This additional check prevents relaying malformed pointers to them.
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 2_000_000:
        raise ReconcileError("native receipt missing or invalid")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or (
        digest(value.get(field)) != _bureau_payload_digest(value, field)
    ):
        raise ReconcileError("native receipt digest mismatch")
    return value


def report(status: str, *, degraded: bool = False, **evidence: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": "grabowski_bureau_runtime_refresh_reconcile",
        "status": status,
        "degraded": degraded,
        **evidence,
    }


class Checkpoint:
    """One recoverable in-flight pointer, never a queue or authority."""

    def __init__(self, path: Path = CHECKPOINT):
        self.path = path

    def load(self) -> dict[str, Any] | None:
        if not os.path.lexists(self.path):
            return None
        if self.path.is_symlink() or self.path.stat().st_size > 4096:
            raise ReconcileError("invalid reconciliation checkpoint")
        value = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or set(value) != {"intent_sha256", "task_id", "phase"}:
            raise ReconcileError("invalid reconciliation checkpoint shape")
        digest(value["intent_sha256"])
        if value["phase"] not in {"prepared", "launching", "running"}:
            raise ReconcileError("invalid reconciliation checkpoint phase")
        if value["phase"] == "running":
            digest(value["task_id"], TASK_ID)
        elif value["task_id"] is not None:
            raise ReconcileError("unexpected executor in checkpoint")
        return value

    def save(self, value: dict[str, Any]) -> None:
        fd, tmp = tempfile.mkstemp(prefix=".bureau-refresh-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(value, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            self._sync_parent()
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def clear(self) -> None:
        self.path.unlink()
        self._sync_parent()

    def _sync_parent(self) -> None:
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class Native:
    """Fixed local adapter; the reserved executor is never invoked directly."""

    def __init__(self, session: Any):
        self.session = session

    async def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        # Flowlines requires public MCP call context when telemetry is enabled.
        # Keep identical target arguments across begin and execute, including
        # context for the target dispatch; the server strips analytics-only fields.
        context = {
            "reason": "Reconcile Bureau runtime refresh: " + name,
            "user_intent": "Keep Bureau runtime refresh autonomous and evidence-bound",
        }
        args = {**arguments, **context}
        timeout = timedelta(seconds=120)
        if name not in TRANSPORT_GATED_TOOLS:
            result = await self.session.call_tool(name, args, read_timeout_seconds=timeout)
            if result.isError or not isinstance(result.structuredContent, dict):
                raise ReconcileError("native readback unavailable: " + name)
            return result.structuredContent
        envelope = {
            "name": "transport-roundtrip", "profile": "operator", "allow_mutation": True,
            **context,
        }
        binding = {"target_tool_name": name, "target_arguments": args}
        try:
            begin = await self.session.call_tool(
                "grip_run",
                {**envelope, "parameters": {"action": "begin", **binding}},
                read_timeout_seconds=timeout,
            )
            begun = begin.structuredContent
            if (begin.isError or not isinstance(begun, dict)
                    or begun.get("status") != "passed"):
                raise ReconcileError("transport challenge not admitted")
            challenge = digest(begun.get("output", {}).get("challenge_receipt_sha256"))
        except Exception as exc:
            # No execute request was sent. A lost challenge response cannot
            # start the target and is safe to re-observe on a subsequent tick.
            raise LaunchNotAdmitted("transport execute not invoked") from exc
        result = await self.session.call_tool(
            "grip_run",
            {**envelope, "parameters": {
                "action": "execute", "challenge_receipt_sha256": challenge, **binding,
            }},
            read_timeout_seconds=timeout,
        )
        value = result.structuredContent
        if result.isError or not isinstance(value, dict) or value.get("status") != "passed":
            raise ReconcileError("transport effect outcome not proven: " + name)
        out = value.get("output")
        if not isinstance(out, dict) or (
            out.get("state") != "executed" or out.get("application_result_observed") is not True
        ):
            raise ReconcileError("transport effect readback unavailable")
        target = out.get("target_result")
        if not isinstance(target, dict) or target.get("isError") or target.get("is_error"):
            raise ReconcileError("native effect result unavailable")
        payload = target.get("structured_content", target.get("structuredContent", target))
        if not isinstance(payload, dict):
            raise ReconcileError("native effect response invalid")
        return payload

    async def cli(self, *args: str) -> dict[str, Any]:
        result = await asyncio.to_thread(
            subprocess.run, [str(CANONICAL_BUREAU_REFRESH), "--state-root",
                             str(CANONICAL_STATE_ROOT), *args],
            capture_output=True, text=True, timeout=180, check=False,
        )
        if result.returncode != 0:
            raise ReconcileError("native Bureau operation blocked: " + args[0])
        value = json.loads(result.stdout)
        if not isinstance(value, dict):
            raise ReconcileError("native Bureau response invalid")
        return value

    async def observe(self) -> dict[str, Any]:
        return await self.cli("observe")

    async def supports_routine(self) -> bool:
        # Installed CLI capability discovery, not execution authority. Older
        # Bureau releases can still complete the historical explicit contract.
        result = await asyncio.to_thread(
            subprocess.run, [str(CANONICAL_BUREAU_REFRESH), "--help"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode != 0:
            raise ReconcileError("installed Bureau CLI capability unavailable")
        if "validate-intent" not in re.findall(r"[a-z][a-z-]+", result.stdout):
            return False
        # The running MCP server can still be an older generation during a
        # rollout/rollback. This is capability discovery, not admission.
        live = await self.call("grabowski_mcp_liveness", {})
        return live.get("bureau_runtime_refresh_routine_supported") is True

    async def prepare(self, observation: dict[str, Any], authority: str | None) -> dict[str, Any]:
        path = observation.get("observation_path")
        if not isinstance(path, str) or Path(path).parent != CANONICAL_STATE_ROOT / "observations":
            raise ReconcileError("observation path not canonical")
        args = ["prepare-intent", "--candidate", path]
        if authority is not None:
            args += ["--approval-task-id", authority]
        return await self.cli(*args)

    async def standby_ready(self, authority: str) -> bool:
        value = await self.call("grabowski_bureau_task_find", {
            "repo": "heimgewebe/bureau", "task_id": authority,
        })
        tasks = value.get("tasks", [])
        if not isinstance(tasks, list):
            raise ReconcileError("standby observation unavailable")
        return len(tasks) == 1 and tasks[0].get("task_id") == authority and (
            tasks[0].get("effective_state") == "ready"
        )

    def intent(self, sha: str) -> dict[str, Any]:
        return native_json(CANONICAL_STATE_ROOT / "intents" / (digest(sha) + ".json"),
                           "intent_sha256")

    def result(self, intent: dict[str, Any]) -> dict[str, Any] | None:
        effect = CANONICAL_STATE_ROOT / "attempts" / digest(intent["target_sha256"]) / "result.json"
        no_effect = CANONICAL_STATE_ROOT / "no-effect-results" / (digest(intent["intent_sha256"]) + ".json")
        if os.path.lexists(no_effect):
            if os.path.lexists(effect) or self.attempt_started(intent):
                raise ReconcileError("no-effect result conflicts with effect attempt")
            value = native_json(no_effect, "result_sha256")
            if value.get("status") != "already_current" or value.get("effect_started") is not False:
                raise ReconcileError("native no-effect result is inconsistent")
            return value
        if not os.path.lexists(effect):
            return None
        return native_json(effect, "result_sha256")

    def attempt_started(self, intent: dict[str, Any]) -> bool:
        path = CANONICAL_STATE_ROOT / "attempts" / digest(intent["target_sha256"]) / "started.json"
        return os.path.lexists(path)

    def target_attempt_exists(self, target_sha256: str) -> bool:
        root = CANONICAL_STATE_ROOT / "attempts" / digest(target_sha256)
        return any(os.path.lexists(root / name) for name in ("started.json", "result.json"))

    async def conflict(self, intent: dict[str, Any]) -> bool:
        # Positive observations defer work; absence is never admission.
        # The reserved server-side executor still acquires/revalidates all leases.
        value = await self.call("grabowski_resource_list", {"limit": 200})
        keys = set(intent["required_resource_keys"])
        owner = "runtime-refresh:" + intent["intent_sha256"][:16]
        leases = value.get("leases")
        if not isinstance(leases, list):
            raise ReconcileError("lease observation unavailable")
        return any(
            row.get("owner_id") != owner
            and any(resource_overlap(row.get("resource_key"), key) for key in keys)
            for row in leases
        )

    async def launch(self, intent: dict[str, Any]) -> str:
        sha = digest(intent["intent_sha256"])
        routine = reserved_executor_intent(intent)
        task = await self.call("grabowski_task_start", {
            "host": "heim-pc", "cwd": "/home/alex",
            "argv": [RESERVED_TASK_COMMAND, "--intent",
                     str(CANONICAL_STATE_ROOT / "intents" / (sha + ".json")),
                     "--expected-intent-sha256", sha,
                     *([] if routine else ["--lease-owner", "runtime-refresh:" + sha[:16],
                                           "--lease-task-id", intent["approval_task_id"]])],
            "resume_policy": "never", "runtime_seconds": 900, "view": "compact",
        })
        if "runtime_refresh_prelaunch_denial" in task:
            denial = task["runtime_refresh_prelaunch_denial"]
            reason = denial.get("reason_code") if isinstance(denial, dict) else None
            if (task.get("task", False) is not None
                    or reason not in {"resource_conflict", "intent_expiring", "authority_validation_denied",
                                      "target_attempt_exists"}
                    or denial.get("schema_version") != 1
                    or denial.get("kind") != "grabowski_bureau_runtime_refresh_prelaunch_denial"
                    or denial.get("status") != "not_started"
                    or denial.get("intent_sha256") != sha
                    or denial.get("target_sha256") != intent["target_sha256"]
                    or denial.get("approval_task_id") != ("" if routine else intent["approval_task_id"])
                    or denial.get("lease_owner") != "runtime-refresh:" + sha[:16]
                    or denial.get("no_task_record_created") is not True
                    or denial.get("no_process_started") is not True
                    or denial.get("current_invocation_prelaunch_cleanup_complete") is not True):
                raise ReconcileError("native prelaunch denial binding invalid")
            raise NativePrelaunchDenied(reason)
        return digest(task.get("task", {}).get("task_id"), TASK_ID)

    async def task_status(self, task_id: str) -> dict[str, Any]:
        return await self.call("grabowski_task_status", {
            "task_id": digest(task_id, TASK_ID), "view": "compact",
        })

    async def release(self, result: dict[str, Any]) -> dict[str, Any]:
        arguments = {
            "target_sha256": digest(result["target_sha256"]),
            "result_sha256": digest(result["result_sha256"]),
        }
        if result.get("status") == "already_current" and result.get("effect_started") is False:
            arguments["intent_sha256"] = digest(result["intent_sha256"])
        return await self.call("grabowski_runtime_refresh_lease_release", arguments)

    async def release_pre_effect(
        self, intent: dict[str, Any], task_id: str, outcome_sha256: str,
    ) -> dict[str, Any]:
        return await self.call("grabowski_runtime_refresh_lease_release", {
            "target_sha256": digest(intent["target_sha256"]),
            "intent_sha256": digest(intent["intent_sha256"]),
            "executor_task_id": digest(task_id, TASK_ID),
            "outcome_receipt_sha256": digest(outcome_sha256),
        })

    async def closeout(self, intent: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        # Execute the existing exact, idempotent CAS through normal operator
        # admission. The deterministic operation identity recovers a lost reply.
        target = digest(result["target_sha256"])
        result_sha = digest(result["result_sha256"])
        started = await self.call("grabowski_task_start", {
            "host": "heim-pc", "cwd": "/home/alex",
            "argv": [str(CANONICAL_BUREAU_REFRESH), "--state-root",
                     str(CANONICAL_STATE_ROOT), "closeout-authority",
                     "--approval-task-id", intent["approval_task_id"],
                     "--target-sha256", target,
                     "--intent-sha256", digest(intent["intent_sha256"]),
                     "--result-sha256", result_sha],
            "operation_identity": {
                "repository_head": digest(intent["main_commit"], SHA40),
                "source_fingerprint_sha256": result_sha,
                "purpose": "bureau-runtime-refresh-closeout",
                "scope_sha256": target,
            },
            "resume_policy": "never", "runtime_seconds": 180, "view": "compact",
        })
        task_id = digest(started.get("task", {}).get("task_id"), TASK_ID)
        status = await self.task_status(task_id)
        if status.get("task_id") != task_id:
            raise ReconcileError("closeout executor identity mismatch")
        if status.get("state") in ACTIVE:
            return {"status": "running", "task_id": task_id}
        lifecycle = status.get("closeout", {})
        if (status.get("state") != "completed"
                or lifecycle.get("terminal") is not True
                or lifecycle.get("lifecycle_evidence_valid") is not True):
            raise ReconcileError("closeout executor not successfully terminal")
        logs = await self.call("grabowski_task_logs", {"task_id": task_id, "max_lines": 20})
        output = logs.get("result", {})
        if output.get("stdout_truncated") is True:
            raise ReconcileError("closeout receipt truncated")
        value = json.loads(output.get("stdout", ""))
        if not isinstance(value, dict):
            raise ReconcileError("closeout receipt invalid")
        return value


def resource_overlap(left: Any, right: Any) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if left == right:
        return True
    if not left.startswith("path:") or not right.startswith("path:"):
        return False
    a, b = Path(left[5:]), Path(right[5:])
    return a in b.parents or b in a.parents


def time_remaining(intent: dict[str, Any]) -> float:
    return (datetime.fromisoformat(intent["expires_at"].replace("Z", "+00:00"))
            - datetime.now(timezone.utc)).total_seconds()


def slo_exceeded(intent: dict[str, Any]) -> bool:
    age = datetime.now(timezone.utc) - datetime.fromisoformat(
        intent["merged_at"].replace("Z", "+00:00")
    )
    return age.total_seconds() > FRESHNESS_SLO_SECONDS


def release_complete(receipt: dict[str, Any], intent: dict[str, Any]) -> bool:
    keys = intent.get("required_resource_keys")
    released = receipt.get("released")
    retained = receipt.get("retained")
    if (not isinstance(keys, list) or not keys
            or receipt.get("state") not in {"complete", "partial", "no_change"}
            or receipt.get("owner_id") != "runtime-refresh:" + digest(intent["intent_sha256"])[:16]
            or receipt.get("resource_keys") != keys
            or not isinstance(released, list) or not isinstance(retained, list)):
        return False
    # Native replay reports no_change / already_absent after a previous
    # successful release. Neither owner_changed nor snapshot_changed is safe.
    if any(row.get("reason") != "already_absent" for row in retained):
        return False
    observed = [row.get("resource_key") for row in released + retained]
    return len(observed) == len(keys) and set(observed) == set(keys)


async def resume(native: Any, checkpoint: Checkpoint, pointer: dict[str, Any]) -> dict[str, Any]:
    intent = native.intent(pointer["intent_sha256"])
    if intent.get("intent_sha256") != pointer["intent_sha256"]:
        raise ReconcileError("checkpoint intent mismatch")
    result = native.result(intent)
    if result is not None and any(result.get(key) != intent.get(key)
                                  for key in ("target_sha256", "intent_sha256", "main_commit")):
        raise ReconcileError("native result binding mismatch")
    task_id = pointer["task_id"]
    if task_id is None:
        # A lost launch reply is not permission to start another executor.
        # Recover only a native result carrying an actual executor unit.
        unit = (result or {}).get("execution_context_preflight", {}).get("systemd_unit")
        match = TASK_UNIT.fullmatch(unit) if isinstance(unit, str) else None
        if match is None:
            return report("launch_outcome_unknown", degraded=True, intent_sha256=pointer["intent_sha256"])
        task_id = match.group(1)
        checkpoint.save({**pointer, "task_id": task_id, "phase": "running"})
    status = await native.task_status(task_id)
    if status.get("task_id") != task_id:
        raise ReconcileError("executor status identity mismatch")
    if status.get("state") in ACTIVE:
        return report("running", degraded=slo_exceeded(intent), task_id=task_id)
    closeout = status.get("closeout", {})
    if closeout.get("terminal") is not True or closeout.get("lifecycle_evidence_valid") is not True:
        return report("executor_outcome_unknown", degraded=True, task_id=task_id)
    # A result can have appeared after the first read; authenticate again.
    result = native.result(intent)
    if result is None and status.get("state") == "failed":
        outcome_sha = closeout.get("outcome_receipt_sha256")
        if isinstance(outcome_sha, str) and SHA256.fullmatch(outcome_sha):
            # The resource authority re-reads the exact reserved task, native
            # output, lifecycle and post-bind snapshots itself. Missing result
            # is only a selector, never proof that no effect occurred.
            released = await native.release_pre_effect(intent, task_id, outcome_sha)
            terminal = released.get("terminal_evidence", {})
            if (
                terminal.get("kind") == "grabowski_runtime_refresh_pre_effect_terminal"
                and terminal.get("intent_sha256") == intent["intent_sha256"]
                and terminal.get("target_sha256") == intent["target_sha256"]
                and terminal.get("executor_task_id") == task_id
                and terminal.get("outcome_receipt_sha256") == outcome_sha
                and terminal.get("effect_started") is False
                and terminal.get("reason_code") in {"main-drift", "blocked_before_apply"}
                and release_complete(released, intent)
            ):
                if terminal["reason_code"] == "main-drift":
                    checkpoint.clear()
                    return report("deferred_terminal_main_drift", task_id=task_id)
                # A persistent pre-apply failure (e.g. unwritable namespace)
                # is not permission to repeat the identical launch every tick.
                observation = await native.observe()
                if (
                    observation.get("status") in {"candidate", "alert", "already_current"}
                    and isinstance(observation.get("main_commit"), str)
                    and SHA40.fullmatch(observation["main_commit"])
                    and observation["main_commit"] != intent["main_commit"]
                ):
                    checkpoint.clear()
                    return report("deferred_terminal_target_changed", task_id=task_id)
                return report("terminal_pre_effect_blocked", degraded=True, task_id=task_id,
                              reason_code=terminal["reason_code"])
    deployed = result is not None and result.get("status") == "deployed" and result.get("effect_started") is True
    no_effect = result is not None and result.get("status") == "already_current" and result.get("effect_started") is False
    routine = reserved_executor_intent(intent)
    failed = (routine and result is not None and result.get("status") == "failed"
              and result.get("effect_started") is False)
    if not (deployed or no_effect or failed):
        return report("terminal_without_proven_deploy", degraded=True, task_id=task_id)
    if any(result.get(key) != intent.get(key) for key in ("target_sha256", "intent_sha256", "main_commit")):
        raise ReconcileError("native result binding mismatch")
    unit = result.get("execution_context_preflight", {}).get("systemd_unit")
    if unit != f"grabowski-task-{task_id}-a1.service":
        raise ReconcileError("native result executor mismatch")
    released = await native.release(result)
    if not release_complete(released, intent):
        return report("lease_release_pending", degraded=True, task_id=task_id)
    if routine:
        checkpoint.clear()
        if failed:
            # Positive terminal pre-effect receipt and lease release; the
            # target ledger prevents any repeated launch on unchanged main.
            return report("target_has_existing_attempt", degraded=True, task_id=task_id,
                          intent_sha256=intent["intent_sha256"], result_sha256=result["result_sha256"])
        return report("deployed" if deployed else "already_current", task_id=task_id,
                      main_commit=intent["main_commit"], result_sha256=result["result_sha256"])
    closed = await native.closeout(intent, result)
    if closed.get("status") == "running":
        return report("closeout_running", degraded=slo_exceeded(intent), task_id=task_id)
    successor = standby(intent["main_commit"])
    evidence = closed.get("closeout", {})
    if (evidence.get("status") != "verified"
            or evidence.get("runtime_result_sha256") != result["result_sha256"]
            or evidence.get("target_sha256") != intent["target_sha256"]
            or evidence.get("intent_sha256") != intent["intent_sha256"]
            or evidence.get("source_commit") != intent["main_commit"]
            or closed.get("task_id") != intent["approval_task_id"]
            or closed.get("successor_standby", {}).get("task_id") != successor
            or not await native.standby_ready(successor)):
        return report("authority_closeout_pending", degraded=True, task_id=task_id)
    checkpoint.clear()
    return report("deployed" if deployed else "already_current", task_id=task_id,
                  main_commit=intent["main_commit"], result_sha256=result["result_sha256"],
                  successor=successor)


async def reconcile(native: Any, checkpoint: Checkpoint) -> dict[str, Any]:
    pointer = checkpoint.load()
    if pointer is not None and pointer["phase"] != "prepared":
        return await resume(native, checkpoint, pointer)
    observation = await native.observe()
    status = observation.get("status")
    if status not in {"already_current", "candidate", "alert"}:
        return report("observation_blocked", degraded=True)
    source = digest(observation.get("deployed_source_commit"), SHA40)
    routine = await native.supports_routine()
    authority = None if routine else standby(source)
    if authority is not None and not await native.standby_ready(authority):
        return report("standby_unavailable", degraded=True, authority=authority)
    if status == "already_current":
        if pointer is not None:
            checkpoint.clear()  # prepared only, never launched
        return report("already_current", main_commit=source)
    if routine and native.target_attempt_exists(digest(observation.get("target_sha256"))):
        # The native target ledger already records the blockade; no new
        # checkpoint state, intent, lease acquisition or retry is needed.
        if pointer is not None:
            checkpoint.clear()
        return report("target_has_existing_attempt", degraded=True,
                      target_sha256=observation["target_sha256"])
    intent = None
    if pointer is not None:
        previous = native.intent(pointer["intent_sha256"])
        if (previous.get("target_sha256") == observation.get("target_sha256")
                and reserved_executor_intent(previous) == routine
                and previous.get("approval_task_id") == authority
                and time_remaining(previous) > MIN_INTENT_REMAINING_SECONDS):
            intent = previous
        else:
            checkpoint.clear()  # new main or expired preparation, no effect started
    if intent is None:
        prepared = await native.prepare(observation, authority)
        intent = native.intent(digest(prepared.get("intent_sha256")))
    sha = digest(intent.get("intent_sha256"))
    if (reserved_executor_intent(intent) != routine
            or intent.get("approval_task_id") != authority
            or intent.get("target_sha256") != observation.get("target_sha256")
            or intent.get("expected_deployed_source_commit") != source):
        raise ReconcileError("prepared intent binding mismatch")
    if native.result(intent) is not None or native.attempt_started(intent):
        return report("target_has_existing_attempt", degraded=True, intent_sha256=sha)
    checkpoint.save({"intent_sha256": sha, "task_id": None, "phase": "prepared"})
    if time_remaining(intent) <= MIN_INTENT_REMAINING_SECONDS:
        return report("deferred_expiring_intent", degraded=status == "alert", authority=authority)
    if await native.conflict(intent):
        return report("deferred_conflict", degraded=status == "alert", authority=authority)
    # Persist before crossing the effect boundary, even if the response is lost.
    checkpoint.save({"intent_sha256": sha, "task_id": None, "phase": "launching"})
    try:
        task_id = await native.launch(intent)
    except NativePrelaunchDenied as denied:
        # Only the synchronous, transport-bound native receipt for this very
        # invocation can reset the launch boundary. A later receipt cannot
        # retroactively resolve an earlier lost reply.
        if denied.reason_code == "resource_conflict":
            checkpoint.save({"intent_sha256": sha, "task_id": None, "phase": "prepared"})
            return report("deferred_conflict", degraded=status == "alert", authority=authority)
        checkpoint.clear()
        if denied.reason_code == "target_attempt_exists":
            return report("target_has_existing_attempt", degraded=True, intent_sha256=sha)
        return report("deferred_stale_prelaunch", degraded=status == "alert",
                      authority=authority, reason_code=denied.reason_code)
    except LaunchNotAdmitted:
        checkpoint.save({"intent_sha256": sha, "task_id": None, "phase": "prepared"})
        return report("launch_not_admitted", degraded=True, authority=authority)
    checkpoint.save({"intent_sha256": sha, "task_id": task_id, "phase": "running"})
    return report("running", degraded=status == "alert", task_id=task_id)


async def run() -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    checkpoint = Checkpoint()
    try:
        with FileLock(str(CHECKPOINT) + ".lock", timeout=0):
            async with streamablehttp_client(MCP_URL) as (reader, writer, _):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    return await reconcile(Native(session), checkpoint)
    except Timeout:
        return report("deferred_local_lock")
    except Exception as exc:
        # Do not publish raw transport errors or fabricate a no-effect result.
        return report("blocked", degraded=True, error_type=type(exc).__name__,
                      reason=str(exc) if isinstance(exc, ReconcileError) else "native operation failed")


def main() -> int:
    result = asyncio.run(run())
    print(json.dumps(result, sort_keys=True))
    return 2 if result.get("degraded") else 0


if __name__ == "__main__":
    raise SystemExit(main())
