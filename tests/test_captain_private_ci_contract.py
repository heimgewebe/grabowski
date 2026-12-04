"""Private repository CI must never impersonate GitHub-required rules."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import grabowski_merge_guard as guard

REPO = "heimgewebe/infra"
URL = f"https://api.github.com/repos/{REPO}"
HEAD = "a" * 40
BASE = "b" * 40
PR = 189
BRANCH = "fix/ssh"
POLICY = {
    "mode": "exact_base_git_cas",
    "github_rules_api_plan_limited": True,
    "private_repository": True,
    "merge_commit_allowed": True,
    "repository": REPO,
    "base_branch": "main",
}
EMPTY = {"status": "green", "required_check_count": 0, "required_check_names": []}


def payload():
    return {
        "total_count": 1,
        "check_runs": [{
            "id": 123,
            "name": "validate",
            "head_sha": HEAD,
            "status": "completed",
            "conclusion": "success",
            "app": {"slug": "github-actions", "owner": {"login": "github"}},
            "pull_requests": [{
                "number": PR,
                "url": f"{URL}/pulls/{PR}",
                "base": {"sha": BASE, "ref": "main", "repo": {"url": URL}},
                "head": {"sha": HEAD, "ref": BRANCH, "repo": {"url": URL}},
            }],
        }],
    }


def retry_payload():
    data = payload()
    old = data["check_runs"][0]
    old.update(conclusion="failure", check_suite={"id": 789},
               details_url=f"https://github.com/{REPO}/actions/runs/321/job/123")
    new = copy.deepcopy(old)
    new.update(id=456, conclusion="success",
               details_url=f"https://github.com/{REPO}/actions/runs/321/job/456")
    data["check_runs"].append(new)
    data["total_count"] = 2
    jobs = {"total_count": 2, "jobs": [
        {"id": check["id"], "name": check["name"], "run_id": 321,
         "run_attempt": attempt, "head_sha": HEAD, "status": check["status"],
         "conclusion": check["conclusion"],
         "check_run_url": f"{URL}/check-runs/{check['id']}",
         "html_url": check["details_url"]}
        for attempt, check in enumerate(data["check_runs"], 1)
    ]}
    run = {"id": 321, "run_attempt": 2, "check_suite_id": 789,
           "head_sha": HEAD, "status": "completed",
           "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}}
    return data, jobs, run


class PrivateRepositoryCIContractTests(unittest.TestCase):
    def probe(self, data=None, names=("validate",), retry_api=None, **overrides):
        data = payload() if data is None else data
        def response(value):
            return {"returncode": 0, "stdout": json.dumps(value), "stderr": ""}
        run = mock.Mock(return_value=response(data))
        if retry_api is not None:
            jobs, workflow = retry_api
            def github(repo, args):
                values = {
                    f"repos/{REPO}/commits/{HEAD}/check-runs?filter=all&per_page=100": data,
                    f"repos/{REPO}/actions/runs/321/jobs?filter=all&per_page=100": jobs,
                    f"repos/{REPO}/actions/runs/321": workflow,
                }
                return response(values[args[1]])
            run.side_effect = github
        params = dict(
            repo_slug=REPO, pr_number=PR, base_branch="main", base_sha=BASE,
            head_branch=BRANCH, head_sha=HEAD, is_cross_repository=False,
            merge_state="CLEAN", base_update_guard=POLICY, required_checks=EMPTY,
        )
        with mock.patch.object(guard, "_repository_policy_expected_checks", return_value=names):
            result = guard.repository_policy_ci_probe(Path("/tmp"), run, **(params | overrides))
        return result, run

    def test_exact_private_check_run_is_bound_to_base_head_and_pr(self):
        result, runner = self.probe()
        self.assertEqual("green", result["status"])
        self.assertEqual(["validate"], result["required_check_names"])
        self.assertEqual(1, result["required_check_count"])
        self.assertEqual(guard.REPOSITORY_POLICY_CI_SOURCE, result["source"])
        self.assertEqual(64, len(result["binding_sha256"]))
        self.assertEqual(BASE, result["binding"]["base_sha"])
        self.assertEqual(HEAD, result["binding"]["head_sha"])
        self.assertEqual([{"name": "validate", "id": 123}], result["binding"]["required_checks"])
        runner.assert_called_once_with(
            Path("/tmp"), ["api", f"repos/{REPO}/commits/{HEAD}/check-runs?filter=all&per_page=100"],
        )
        newer = payload()
        newer["check_runs"][0]["id"] = 456
        self.assertNotEqual(result["binding_sha256"], self.probe(newer)[0]["binding_sha256"])

    def test_missing_plan_limit_proof_or_wrong_route_blocks_before_check_query(self):
        for changes in (
            {"base_update_guard": None},
            {"base_update_guard": POLICY | {"mode": "server_enforced"}},
            {"base_update_guard": POLICY | {"private_repository": False}},
            {"base_update_guard": POLICY | {"github_rules_api_plan_limited": False}},
            {"base_update_guard": POLICY | {"merge_commit_allowed": False}},
            {"base_update_guard": POLICY | {"repository": "other/repo"}},
            {"base_update_guard": POLICY | {"base_branch": "dev"}},
            {"is_cross_repository": True},
            {"is_cross_repository": None},
            {"merge_state": "BLOCKED"},
            {"merge_state": "UNSTABLE"},
            {"required_checks": {"status": "unavailable"}},
            {"required_checks": {"status": "not_green", "required_check_count": 1}},
            {"required_checks": EMPTY | {"required_check_count": 1}},
            {"required_checks": EMPTY | {"required_check_count": False}},
        ):
            with self.subTest(changes=changes):
                result, runner = self.probe(**changes)
                self.assertEqual("blocked", result["status"])
                runner.assert_not_called()

    def test_invalid_missing_or_duplicate_policy_never_passes(self):
        for names in ((), ("validate", "validate"), ("",), ("other",)):
            with self.subTest(names=names):
                result, _ = self.probe(names=names)
                self.assertEqual("blocked", result["status"])

    def test_unavailable_or_incomplete_provider_payload_never_passes(self):
        for data in ({}, {"total_count": 101, "check_runs": payload()["check_runs"]},
                     {"total_count": 2, "check_runs": payload()["check_runs"]},
                     {"total_count": 0, "check_runs": []},
                     {"total_count": 1, "check_runs": [None]}):
            with self.subTest(data=data):
                self.assertEqual("blocked", self.probe(data)[0]["status"])

    def test_duplicates_even_two_successes_block(self):
        data = payload()
        data["check_runs"].append(copy.deepcopy(data["check_runs"][0]))
        data["check_runs"][1]["id"] = 124
        data["total_count"] = 2
        self.assertEqual("blocked", self.probe(data)[0]["status"])

    def test_verified_same_workflow_retry_selects_current_attempt(self):
        for reversed_order in (False, True):
            data, jobs, workflow = retry_payload()
            if reversed_order:
                data["check_runs"].reverse()
                jobs["jobs"].reverse()
            with self.subTest(reversed_order=reversed_order):
                result, runner = self.probe(data, retry_api=(jobs, workflow))
                self.assertEqual("green", result["status"])
                self.assertEqual([{"name": "validate", "id": 456}],
                                 result["binding"]["required_checks"])
                self.assertEqual(3, runner.call_count)

    def test_retry_ambiguity_or_unproven_supersession_stays_blocked(self):
        cases = (
            ("same-attempt", lambda d,j,r: j["jobs"][1].update(run_attempt=1)),
            ("foreign-suite", lambda d,j,r: d["check_runs"][1].update(check_suite={"id": 999})),
            ("foreign-run", lambda d,j,r: d["check_runs"][1].update(
                details_url=f"https://github.com/{REPO}/actions/runs/999/job/456")),
            ("foreign-job-head", lambda d,j,r: j["jobs"][0].update(head_sha="c" * 40)),
            ("incomplete-jobs", lambda d,j,r: j.update(total_count=3)),
            ("missing-job", lambda d,j,r: j.update(total_count=1, jobs=j["jobs"][:1])),
            ("stale-run", lambda d,j,r: r.update(run_attempt=3)),
            ("newer-run-active", lambda d,j,r: r.update(status="in_progress")),
            ("wrong-run-suite", lambda d,j,r: r.update(check_suite_id=999)),
            ("foreign-run-repo", lambda d,j,r: r.update(repository={"full_name": "other/repo"})),
            ("old-job-unfinished", lambda d,j,r: (
                d["check_runs"][0].update(status="in_progress"),
                j["jobs"][0].update(status="in_progress"))),
            ("wrong-job-binding", lambda d,j,r: j["jobs"][1].update(
                check_run_url=f"{URL}/check-runs/123")),
        )
        for label, mutate in cases:
            data, jobs, workflow = retry_payload()
            mutate(data, jobs, workflow)
            with self.subTest(case=label):
                self.assertEqual("blocked", self.probe(data, retry_api=(jobs, workflow))[0]["status"])

    def test_latest_retry_must_itself_pass_exact_pr_bound_check(self):
        for status, conclusion in (("completed", "failure"), ("in_progress", None)):
            data, jobs, workflow = retry_payload()
            data["check_runs"][1].update(status=status, conclusion=conclusion)
            jobs["jobs"][1].update(status=status, conclusion=conclusion)
            with self.subTest(status=status, conclusion=conclusion):
                self.assertEqual("blocked", self.probe(data, retry_api=(jobs, workflow))[0]["status"])
        data, jobs, workflow = retry_payload()
        data["check_runs"][1]["pull_requests"] = []
        self.assertEqual("blocked", self.probe(data, retry_api=(jobs, workflow))[0]["status"])

    def test_wrong_check_head_app_or_completion_blocks(self):
        for change in (
            {"head_sha": "c" * 40},
            {"app": {"slug": "other", "owner": {"login": "github"}}},
            {"app": {"slug": "github-actions", "owner": {"login": "other"}}},
            {"status": "in_progress"},
            {"conclusion": "failure"},
            {"conclusion": "skipped"},
            {"id": True},
            {"pull_requests": []},
        ):
            data = payload()
            data["check_runs"][0].update(change)
            with self.subTest(change=change):
                self.assertEqual("blocked", self.probe(data)[0]["status"])

    def test_wrong_pr_base_head_branch_or_repository_blocks(self):
        for side, field, value in (
            ("base", "sha", "c" * 40),
            ("head", "sha", "c" * 40),
            ("base", "ref", "dev"),
            ("head", "ref", "wrong"),
            ("head", "repo", {"url": "https://api.github.com/repos/other/infra"}),
            ("base", "repo", {"url": "https://api.github.com/repos/other/infra"}),
        ):
            data = payload()
            data["check_runs"][0]["pull_requests"][0][side][field] = value
            with self.subTest(side=side, field=field):
                self.assertEqual("blocked", self.probe(data)[0]["status"])
        for field, value in (("number", PR + 1), ("url", f"{URL}/pulls/1")):
            data = payload()
            data["check_runs"][0]["pull_requests"][0][field] = value
            self.assertEqual("blocked", self.probe(data)[0]["status"])


class PrivateRepositoryCIDispatchTests(unittest.TestCase):
    def setUp(self):
        self.live = {
            "number": PR, "state": "OPEN", "headRefName": BRANCH,
            "headRefOid": HEAD, "baseRefName": "main", "baseRefOid": BASE,
            "isDraft": False, "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN", "isCrossRepository": False,
        }
        self.bindings = {
            "repository": REPO, "pull_request": PR, "head_branch": BRANCH,
            "head_sha": HEAD, "base_branch": "main", "base_sha": BASE,
            "is_cross_repository": False,
        }
        self.data = payload()
        self.required = EMPTY
        self.policy = POLICY
        self.runner = mock.Mock(side_effect=self.github)
        self.guard = object.__new__(guard.CaptainMergeGuardRunner)
        self.guard.action = {"target": {"repo": REPO, "pr": PR}}
        self.guard.repo_path = Path("/tmp")
        self.guard.github_runner = self.runner
        self.guard.receipt = {}
        self.guard._revalidate_codex_review = mock.Mock(return_value=[])
        self.policy_names = mock.patch.object(
            guard, "_repository_policy_expected_checks", return_value=("validate",)
        )
        self.policy_names.start()
        self.addCleanup(self.policy_names.stop)
        self.required_patch = mock.patch.object(
            guard, "required_pr_checks_probe", side_effect=lambda *a, **k: self.required
        )
        self.required_patch.start()
        self.addCleanup(self.required_patch.stop)
        self.guard_patch = mock.patch.object(
            guard, "verify_github_base_update_guard",
            side_effect=lambda *a, **k: (self.policy, {}, []),
        )
        self.guard_patch.start()
        self.addCleanup(self.guard_patch.stop)
        observed = guard.repository_policy_ci_probe(
            Path("/tmp"), self.runner, repo_slug=REPO, pr_number=PR,
            base_branch="main", base_sha=BASE, head_branch=BRANCH, head_sha=HEAD,
            is_cross_repository=False, merge_state="CLEAN",
            base_update_guard=POLICY, required_checks=EMPTY,
        )
        self.assertEqual("green", observed["status"])
        self.guard.parameters = {"ci_evidence": {
            "state": "passed", "source": guard.REPOSITORY_POLICY_CI_SOURCE,
            "head_sha": HEAD, "base_sha": BASE,
            "binding_sha256": observed["binding_sha256"],
            "required_check_count": 1, "required_check_names": ["validate"],
        }}

    def github(self, repo, args):
        if args[:2] == ["pr", "view"]:
            value = self.live
        elif args == ["api", f"repos/{REPO}/commits/{HEAD}/check-runs?filter=all&per_page=100"]:
            value = self.data
        else:
            raise AssertionError(args)
        return {"returncode": 0, "stdout": json.dumps(value), "stderr": ""}

    def test_exact_bound_dispatch_revalidates_current_check(self):
        self.assertEqual([], self.guard._revalidate_dispatch_bindings(self.bindings))
        self.assertEqual("green", self.guard.receipt["dispatch_repository_policy_ci"]["status"])
        self.data["check_runs"][0]["conclusion"] = "failure"
        self.assertIn(
            "merge_guard_dispatch_repository_policy_ci_not_exact_green",
            self.guard._revalidate_dispatch_bindings(self.bindings),
        )

    def test_changed_check_identity_requires_new_settlement(self):
        self.data["check_runs"][0]["id"] = 456
        self.assertIn(
            "merge_guard_dispatch_repository_policy_ci_not_exact_green",
            self.guard._revalidate_dispatch_bindings(self.bindings),
        )

    def test_drifted_base_or_head_blocks_before_dispatch(self):
        for field in ("baseRefOid", "headRefOid"):
            with self.subTest(field=field):
                old = self.live[field]
                self.live[field] = "c" * 40
                self.assertIn(
                    f"merge_guard_dispatch_revalidation_drift:{field}",
                    self.guard._revalidate_dispatch_bindings(self.bindings),
                )
                self.live[field] = old

    def test_changed_provider_policy_or_required_checks_never_reuses_fallback(self):
        for policy, required in (
            (POLICY | {"mode": "strict_required_status_checks_ruleset"}, EMPTY),
            (POLICY, {"status": "green", "required_check_count": 1,
                      "required_check_names": ["validate"]}),
        ):
            with self.subTest(policy=policy, required=required):
                self.policy, self.required = policy, required
                self.assertIn(
                    "merge_guard_dispatch_repository_policy_ci_not_exact_green",
                    self.guard._revalidate_dispatch_bindings(self.bindings),
                )

    def test_mutated_evidence_binding_never_passes(self):
        original = dict(self.guard.parameters["ci_evidence"])
        for change in (
            {"binding_sha256": "0" * 64}, {"required_check_names": ["other"]},
            {"required_check_count": 2}, {"base_sha": "c" * 40},
            {"head_sha": "c" * 40},
        ):
            with self.subTest(change=change):
                self.guard.parameters["ci_evidence"] = original | change
                self.assertIn(
                    "merge_guard_dispatch_repository_policy_ci_not_exact_green",
                    self.guard._revalidate_dispatch_bindings(self.bindings),
                )
