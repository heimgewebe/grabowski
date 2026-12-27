from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def _load_gate():
    spec = importlib.util.spec_from_file_location(
        "grabowski_pr_review_gate_target_matrix_test",
        ROOT / "tools" / "pr_review_gate.py",
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load pr_review_gate")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pr_review_gate = _load_gate()


class PrReviewGateTargetMatrixTests(unittest.TestCase):
    def _native_pr_state(self):
        return {
            "repoName": "alexdermohr/geistreiche",
            "headRepoName": "alexdermohr/geistreiche",
            "pr": {
                "number": 53,
                "url": "https://github.com/alexdermohr/geistreiche/pull/53",
                "state": "OPEN", "baseRefName": "main",
                "headRefOid": "a" * 40, "baseRefOid": "b" * 40,
            },
        }

    def test_native_required_checks_without_local_catalog(self) -> None:
        state = self._native_pr_state()
        repo = Path("/tmp/geistreiche")
        with (
            mock.patch.object(pr_review_gate, "_required_check_catalog_text_at_revision", return_value=None),
            mock.patch.object(pr_review_gate, "_workflow_text_at_revision", return_value=None),
            mock.patch.object(pr_review_gate, "_run_json", side_effect=[
                [{"name": "scratch-validation", "state": "SUCCESS", "bucket": "pass"}],
                state["pr"],
            ]) as query,
        ):
            self.assertEqual(pr_review_gate.expected_check_names_for_pr(repo, state), ("scratch-validation",))
        self.assertEqual(query.call_args_list, [
            mock.call(repo, ["gh", "pr", "checks", "53", "--repo", "alexdermohr/geistreiche",
                             "--required", "--json", "name,state,bucket"]),
            mock.call(repo, ["gh", "pr", "view", "53", "--repo", "alexdermohr/geistreiche",
                             "--json", "number,url,state,baseRefName,baseRefOid,headRefOid"]),
        ])

    def test_native_fallback_cannot_mask_bad_or_explicit_repository_policy(self) -> None:
        repo, state = Path("/tmp/geistreiche"), self._native_pr_state()
        for policy in ('not-json', '{"schema_version":1,"required_checks":["special-required"]}'):
            with (self.subTest(policy=policy),
                mock.patch.object(pr_review_gate, "_required_check_catalog_text_at_revision", return_value=policy),
                mock.patch.object(pr_review_gate, "_run_json", side_effect=AssertionError("no native fallback")),
            ):
                if policy == 'not-json':
                    with self.assertRaisesRegex(pr_review_gate.GateInputError, "not valid JSON"):
                        pr_review_gate.expected_check_names_for_pr(repo, state)
                else:
                    self.assertEqual(pr_review_gate.expected_check_names_for_pr(repo, state), ("special-required",))

    def test_native_fallback_fails_closed_on_missing_duplicate_failed_or_drifting_evidence(self) -> None:
        repo, state = Path("/tmp/geistreiche"), self._native_pr_state()
        passed = {"name": "scratch-validation", "state": "SUCCESS", "bucket": "pass"}
        for label, responses in (
            ("provider error", [RuntimeError("query failed")]),
            ("empty", [[]]),
            ("malformed", [{"checks": [passed]}]),
            ("duplicate", [[passed, passed]]),
            ("pending", [[{**passed, "bucket": "pending"}]]),
            ("skipped", [[{**passed, "bucket": "skipping"}]]),
            ("head drift", [[passed], {**state["pr"], "headRefOid": "c" * 40}]),
            ("base drift", [[passed], {**state["pr"], "baseRefOid": "c" * 40}]),
        ):
            with (self.subTest(label=label),
                mock.patch.object(pr_review_gate, "_required_check_catalog_text_at_revision", return_value=None),
                mock.patch.object(pr_review_gate, "_workflow_text_at_revision", return_value=None),
                mock.patch.object(pr_review_gate, "_run_json", side_effect=responses),
            ):
                with self.assertRaises(pr_review_gate.GateInputError):
                    pr_review_gate.expected_check_names_for_pr(repo, state)

    def test_native_fallback_requires_target_identity_and_does_not_change_private_cas_policy(self) -> None:
        state = self._native_pr_state()
        repo = Path("/tmp/geistreiche")
        with (
            mock.patch.object(pr_review_gate, "_required_check_catalog_text_at_revision", return_value=None),
            mock.patch.object(pr_review_gate, "_workflow_text_at_revision", return_value=None),
            mock.patch.object(pr_review_gate, "_run_json", side_effect=AssertionError("no unbound native query")),
        ):
            with self.assertRaises(pr_review_gate.MissingRepositoryCheckPolicy):
                pr_review_gate.expected_check_names_for_repo(
                    repo, repo_name=state["repoName"],
                    head_sha=state["pr"]["headRefOid"], base_sha=state["pr"]["baseRefOid"],
                )
            state["repoName"] = "unrelated/geistreiche"
            with self.assertRaisesRegex(pr_review_gate.GateInputError, "exact open PR identity"):
                pr_review_gate.expected_check_names_for_pr(repo, state)

    def test_base_catalog_governs_current_pr_and_head_catalog_is_only_validated(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            head_catalog = '{"schema_version":1,"required_checks":["weak"]}'
            base_catalog = '{"schema_version":1,"required_checks":["ci","Web E2E"]}'
            with mock.patch.object(
                pr_review_gate,
                "_required_check_catalog_text_at_revision",
                side_effect=[head_catalog, base_catalog],
            ) as read_catalog:
                result = pr_review_gate.expected_check_names_for_repo(
                    repo,
                    repo_name="heimgewebe/weltgewebe",
                    head_repo_name="contributor/weltgewebe",
                    head_sha="a" * 40,
                    base_sha="b" * 40,
                )
            self.assertEqual(result, ("ci", "Web E2E"))
            self.assertEqual(
                read_catalog.call_args_list,
                [
                    mock.call(repo, "a" * 40, repo_name="contributor/weltgewebe"),
                    mock.call(repo, "b" * 40, repo_name="heimgewebe/weltgewebe"),
                ],
            )

    def test_invalid_head_catalog_blocks_even_when_base_policy_is_valid(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(
                pr_review_gate,
                "_required_check_catalog_text_at_revision",
                side_effect=["not-json", '{"schema_version":1,"required_checks":["ci"]}'],
            ) as read_catalog:
                with self.assertRaisesRegex(
                    pr_review_gate.GateInputError, "not valid JSON"
                ):
                    pr_review_gate.expected_check_names_for_repo(
                        repo,
                        repo_name="heimgewebe/weltgewebe",
                        head_sha="a" * 40,
                        base_sha="b" * 40,
                    )
            self.assertEqual(read_catalog.call_count, 1)

    def test_weltgewebe_bootstrap_applies_when_base_has_no_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(
                pr_review_gate,
                "_required_check_catalog_text_at_revision",
                return_value=None,
            ) as read_catalog:
                result = pr_review_gate.expected_check_names_for_repo(
                    repo,
                    repo_name="heimgewebe/weltgewebe",
                    head_sha="a" * 40,
                    base_sha="b" * 40,
                )
            self.assertEqual(result, ("Detect docs updates", "Core Guard Tests"))
            self.assertEqual(read_catalog.call_count, 2)

    def test_familiengewebe_bootstrap_uses_all_three_real_checks(self) -> None:
        expected = ("test (3.11)", "test (3.13)", "postgres")
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            for head in (None, '{"schema_version":1,"required_checks":["test (3.11)"]}'):
                with self.subTest(head=head), mock.patch.object(
                    pr_review_gate, "_required_check_catalog_text_at_revision",
                    side_effect=[head, None],
                ), mock.patch.object(
                    pr_review_gate, "_workflow_text_at_revision",
                    side_effect=AssertionError("must not use a weaker fallback"),
                ):
                    self.assertEqual(
                        pr_review_gate.expected_check_names_for_repo(
                            repo, repo_name="heimgewebe/familiengewebe",
                            head_sha="a" * 40, base_sha="b" * 40,
                        ),
                        expected,
                    )
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                side_effect=[None, '{"schema_version":1,"required_checks":["new-base-check"]}'],
            ):
                self.assertEqual(
                    pr_review_gate.expected_check_names_for_repo(
                        repo, repo_name="heimgewebe/familiengewebe",
                        head_sha="a" * 40, base_sha="b" * 40,
                    ),
                    ("new-base-check",),
                )

    def test_familiengewebe_bootstrap_missing_or_non_green_check_blocks(self) -> None:
        names = pr_review_gate.BOOTSTRAP_EXPECTED_CHECK_NAMES_BY_REPO["heimgewebe/familiengewebe"]
        self._assert_non_green_blocks("heimgewebe/familiengewebe", names)

    def test_dashboard_bootstrap_requires_node_test_until_base_catalog_exists(self) -> None:
        repo_name = "heimgewebe/heim-pc-dashboard-chatgpt-app"
        proposed = '{"schema_version":1,"required_checks":["replacement"]}'
        for head, base, expected in (
            (None, None, ("test",)),
            (proposed, None, ("test",)),
            (None, proposed, ("replacement",)),
        ):
            with self.subTest(head=head, base=base), mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                side_effect=[head, base],
            ):
                names = pr_review_gate.expected_check_names_for_repo(
                    ROOT, repo_name=repo_name, head_sha="a" * 40, base_sha="b" * 40,
                )
                self.assertEqual(names, expected)
        self._assert_non_green_blocks(repo_name, ("test",))

    def _assert_non_green_blocks(self, repo_name: str, names: tuple[str, ...]) -> None:
        state = {
            "repoName": repo_name,
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "isolated required-check evaluator fixture",
            "pr": {
                "number": 1, "state": "OPEN", "isDraft": False,
                "mergeStateStatus": "CLEAN", "mergeable": "MERGEABLE",
                "headRefOid": "a" * 40, "baseRefOid": "b" * 40,
                "changedFiles": 1, "additions": 1, "deletions": 0,
                "files": [{"path": "docs/plan.md"}],
                "reviews": [], "latestReviews": [], "comments": [],
            },
            "checks": [],
            "reviewComments": [],
        }
        for target in names:
            for outcome in ("missing", "failure", "pending", "skipping", "renamed"):
                with self.subTest(target=target, outcome=outcome):
                    checks = [{"name": name, "bucket": "pass"} for name in names if name != target]
                    if outcome == "renamed":
                        checks.append({"name": target + "-renamed", "bucket": "pass"})
                    elif outcome != "missing":
                        checks.append({"name": target, "bucket": outcome})
                    state["checks"] = checks
                    result = pr_review_gate.evaluate_review_gate(state, expected_check_names=names)
                    self.assertEqual(result["verdict"], "BLOCK")
                    self.assertIn("expected check(s) missing or non-green: " + target, result["failures"])
        state["checks"] = [{"name": name, "bucket": "pass"} for name in names]
        result = pr_review_gate.evaluate_review_gate(state, expected_check_names=names)
        self.assertFalse(any(f.startswith("expected check(s) missing or non-green") for f in result["failures"]))

    def test_kleinanzeiger_bootstrap_uses_all_six_real_customer_ci_checks(self) -> None:
        # Renamed from mark-api; source/Wheel/Windows jobs are universal on
        # real PR #219 and subsequent stacked customer PRs #220–#225.
        expected = (
            "verify", "verify-py313",
            "installed-offline", "installed-offline-py313",
            "windows-installed-py3.12", "windows-installed-py3.13",
        )
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                return_value=None,
            ) as read_catalog, mock.patch.object(
                pr_review_gate, "_workflow_text_at_revision",
                side_effect=AssertionError("must not fall back to weaker workflow"),
            ):
                actual = pr_review_gate.expected_check_names_for_repo(
                    repo, repo_name="alexdermohr/kleinanzeiger",
                    head_sha="a" * 40, base_sha="b" * 40,
                )
            self.assertEqual(actual, expected)
            self.assertEqual(read_catalog.call_count, 2)

    def test_kleinanzeiger_unmerged_head_cannot_reduce_bootstrap_to_one_check(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                side_effect=[
                    '{"schema_version":1,"required_checks":["verify"]}',
                    None,
                ],
            ):
                names = pr_review_gate.expected_check_names_for_repo(
                    Path(raw), repo_name="alexdermohr/kleinanzeiger",
                    head_sha="a" * 40, base_sha="b" * 40,
                )
        self.assertEqual(len(names), 6)
        self.assertIn("windows-installed-py3.13", names)

    def test_kleinanzeiger_missing_failed_skipped_or_renamed_check_blocks(self) -> None:
        names = pr_review_gate.BOOTSTRAP_EXPECTED_CHECK_NAMES_BY_REPO[
            "alexdermohr/kleinanzeiger"
        ]
        state = {
            "repoName": "alexdermohr/kleinanzeiger",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "isolated required-check evaluator fixture",
            "pr": {
                "number": 219, "state": "OPEN", "isDraft": False,
                "mergeStateStatus": "CLEAN", "mergeable": "MERGEABLE",
                "headRefOid": "a" * 40, "baseRefOid": "b" * 40,
                "changedFiles": 1, "additions": 1, "deletions": 0,
                "files": [{"path": "docs/portfolio.md"}],
                "reviews": [], "latestReviews": [], "comments": [],
            },
            "checks": [],
            "reviewComments": [],
        }
        for target in names:
            for kind in ("missing", "failure", "pending", "skipping", "renamed"):
                with self.subTest(target=target, kind=kind):
                    checks = [{"name": name, "bucket": "pass"} for name in names
                              if name != target]
                    if kind == "renamed":
                        checks.append({"name": target+"-renamed", "bucket": "pass"})
                    elif kind != "missing":
                        checks.append({"name": target, "bucket": kind})
                    state["checks"] = checks
                    result = pr_review_gate.evaluate_review_gate(
                        state, expected_check_names=names,
                    )
                    self.assertEqual(result["verdict"], "BLOCK")
                    self.assertIn(
                        "expected check(s) missing or non-green: " + target,
                        result["failures"],
                    )

        state["checks"] = [{"name": name, "bucket": "pass"} for name in names]
        fully_green = pr_review_gate.evaluate_review_gate(
            state, expected_check_names=names,
        )
        self.assertFalse(any(
            line.startswith("expected check(s) missing or non-green")
            for line in fully_green["failures"]
        ))

    def test_nixer_bootstrap_requires_real_nixer_ci_on_missing_base_catalog(self) -> None:
        # A green live check must not be accepted until its exact name is code-owned.
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                return_value=None,
            ) as read_catalog, mock.patch.object(
                pr_review_gate, "_workflow_text_at_revision", return_value=None,
            ):
                result = pr_review_gate.expected_check_names_for_repo(
                    repo,
                    repo_name="heimgewebe/nixer",
                    head_sha="a" * 40,
                    base_sha="b" * 40,
                )
            self.assertEqual(result, ("nixer-ci",))
            self.assertEqual(
                read_catalog.call_args_list,
                [
                    mock.call(repo, "a" * 40, repo_name="heimgewebe/nixer"),
                    mock.call(repo, "b" * 40, repo_name="heimgewebe/nixer"),
                ],
            )

    def test_nabu_first_pr_cannot_self_authorize_a_different_check(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            head = '{"schema_version":1,"required_checks":["fake-green-check"]}'
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                side_effect=[head, None],
            ), mock.patch.object(
                pr_review_gate, "_workflow_text_at_revision", return_value=None,
            ):
                self.assertEqual(
                    pr_review_gate.expected_check_names_for_repo(
                        repo, repo_name="heimgewebe/nabu",
                        head_sha="a" * 40, base_sha="b" * 40,
                    ),
                    ("test",),
                )

    def test_nixer_unmerged_head_catalog_cannot_replace_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            head = '{"schema_version":1,"required_checks":["fake-green-check"]}'
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                side_effect=[head, None],
            ), mock.patch.object(
                pr_review_gate, "_workflow_text_at_revision", return_value=None,
            ):
                result = pr_review_gate.expected_check_names_for_repo(
                    repo,
                    repo_name="heimgewebe/nixer",
                    head_sha="a" * 40,
                    base_sha="b" * 40,
                )
            self.assertEqual(result, ("nixer-ci",))

    def test_nixer_required_check_rejects_missing_renamed_failed_skipped_and_pending(self) -> None:
        state = {
            "repoName": "heimgewebe/nixer",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "isolated required-check evaluator fixture",
            "pr": {
                "number": 13,
                "state": "OPEN",
                "isDraft": False,
                "mergeStateStatus": "CLEAN",
                "mergeable": "MERGEABLE",
                "headRefOid": "a" * 40,
                "baseRefOid": "b" * 40,
                "changedFiles": 1,
                "additions": 1,
                "deletions": 0,
                "files": [{"path": "docs/note.md"}],
                "reviews": [],
                "latestReviews": [],
                "comments": [],
            },
            "checks": [],
            "reviewComments": [],
        }
        invalid_cases = (
            [],
            [{"name": "fake-green-check", "bucket": "pass"}],
            [{"name": "nixer-ci", "bucket": "failure"}],
            [{"name": "nixer-ci", "bucket": "skipping"}],
            [{"name": "nixer-ci", "bucket": "pending"}],
            [{"name": "nixer-ci", "bucket": "pass"}, {"name": "nixer-ci", "bucket": "failure"}],
        )
        for checks in invalid_cases:
            with self.subTest(checks=checks):
                state["checks"] = checks
                result = pr_review_gate.evaluate_review_gate(
                    state, expected_check_names=("nixer-ci",)
                )
                self.assertIn(
                    "expected check(s) missing or non-green: nixer-ci",
                    result["failures"],
                )
                self.assertEqual("BLOCK", result["verdict"])

        state["checks"] = [{"name": "nixer-ci", "bucket": "pass"}]
        accepted_check = pr_review_gate.evaluate_review_gate(
            state, expected_check_names=("nixer-ci",)
        )
        self.assertNotIn(
            "expected check(s) missing or non-green: nixer-ci",
            accepted_check["failures"],
        )

    def test_infra_single_validate_bootstrap_is_not_overridden_by_pr(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                side_effect=['{"schema_version":1,"required_checks":["fake-green-check"]}', None],
            ), mock.patch.object(
                pr_review_gate, "_workflow_text_at_revision",
                side_effect=AssertionError("Infra must not fall through to a matrix parser"),
            ):
                self.assertEqual(
                    pr_review_gate.expected_check_names_for_repo(
                        Path(raw), repo_name="heimgewebe/infra",
                        head_sha="a" * 40, base_sha="b" * 40,
                    ),
                    ("validate",),
                )

    def test_infra_required_check_rejects_missing_renamed_failed_skipped_and_pending(self) -> None:
        state = {
            "repoName": "heimgewebe/infra",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "isolated required-check evaluator fixture",
            "pr": {
                "number": 13,
                "state": "OPEN",
                "isDraft": False,
                "mergeStateStatus": "CLEAN",
                "mergeable": "MERGEABLE",
                "headRefOid": "a" * 40,
                "baseRefOid": "b" * 40,
                "changedFiles": 1,
                "additions": 1,
                "deletions": 0,
                "files": [{"path": "docs/note.md"}],
                "reviews": [],
                "latestReviews": [],
                "comments": [],
            },
            "checks": [],
            "reviewComments": [],
        }
        invalid_cases = (
            [],
            [{"name": "fake-green-check", "bucket": "pass"}],
            [{"name": "validate", "bucket": "failure"}],
            [{"name": "validate", "bucket": "skipping"}],
            [{"name": "validate", "bucket": "pending"}],
            [{"name": "validate", "bucket": "pass"}, {"name": "validate", "bucket": "failure"}],
        )
        for checks in invalid_cases:
            with self.subTest(checks=checks):
                state["checks"] = checks
                result = pr_review_gate.evaluate_review_gate(
                    state, expected_check_names=("validate",)
                )
                self.assertIn(
                    "expected check(s) missing or non-green: validate",
                    result["failures"],
                )
                self.assertEqual("BLOCK", result["verdict"])

        state["checks"] = [{"name": "validate", "bucket": "pass"}]
        accepted_check = pr_review_gate.evaluate_review_gate(
            state, expected_check_names=("validate",)
        )
        self.assertNotIn(
            "expected check(s) missing or non-green: validate",
            accepted_check["failures"],
        )

    def test_mitschreiber_bootstrap_applies_when_base_has_no_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(pr_review_gate, "_required_check_catalog_text_at_revision", return_value=None) as read_catalog:
                result = pr_review_gate.expected_check_names_for_repo(repo, repo_name="heimgewebe/mitschreiber", head_sha="a" * 40, base_sha="b" * 40)
            self.assertEqual(result, ("ci / reusable-ci",))
            self.assertEqual(read_catalog.call_count, 2)

    def test_direct_cutover_bootstrap_mappings_apply_when_base_has_no_catalog(self) -> None:
        cases = {
            "heimgewebe/audio": ("safety",),
            "heimgewebe/infra": ("validate",),
            "heimgewebe/asr": ("validate (3.10)", "validate (3.12)"),
            "heimgewebe/chronik": ("repo-root", "templates"),
            "heimgewebe/hausKI": ("Detect changes",),
            "heimgewebe/hauski": ("Detect changes",),
            "heimgewebe/hausKI-audio": ("scan",),
            "heimgewebe/hauski-audio": ("scan",),
            "Hall-of-Memory/Hall-of-Memory": ("verify",),
            "alexdermohr/beziehungsgestaltung-okja": ("Inhalte und Navigation",),
            "heimgewebe/nabu": ("test",),
            "alexdermohr/mark-api": ("verify",),
            "alexdermohr/kleinanzeiger": ("verify", "verify-py313", "installed-offline", "installed-offline-py313", "windows-installed-py3.12", "windows-installed-py3.13"),
            "heimgewebe/metarepo": ("ci (ubuntu-latest)", "ci (macos-latest)"),
            "heimgewebe/systemkatalog": ("Repository Contract", "Secret Scan"),
        }
        for repo_name, expected in cases.items():
            with self.subTest(repo_name=repo_name), tempfile.TemporaryDirectory() as raw:
                repo = Path(raw)
                with mock.patch.object(
                    pr_review_gate,
                    "_required_check_catalog_text_at_revision",
                    return_value=None,
                ) as read_catalog:
                    result = pr_review_gate.expected_check_names_for_repo(
                        repo,
                        repo_name=repo_name,
                        head_sha="a" * 40,
                        base_sha="b" * 40,
                    )
                self.assertEqual(result, expected)
                self.assertEqual(read_catalog.call_count, 2)

    def test_required_check_catalog_rejects_invalid_duplicate_and_oversized_entries(self) -> None:
        too_many = {
            "schema_version": 1,
            "required_checks": [f"check-{index}" for index in range(65)],
        }
        invalid = (
            '{}',
            '{"schema_version":2,"required_checks":["ci"]}',
            '{"schema_version":1,"required_checks":[]}',
            '{"schema_version":1,"required_checks":["ci"," ci "]}',
            '{"schema_version":1,"required_checks":[1]}',
            '{"schema_version":1,"required_checks":["ci"],"typo":true}',
            json.dumps(too_many),
            json.dumps({"schema_version": 1, "required_checks": ["x" * 201]}),
        )
        for text in invalid:
            with self.subTest(text=text[:80]):
                with self.assertRaises(pr_review_gate.GateInputError):
                    pr_review_gate._required_check_names_from_catalog(text)

    def test_reads_block_python_matrix_from_validate_job(self) -> None:
        text = """name: validate
jobs:
  docs:
    strategy:
      matrix:
        python-version: ["3.9"]
  validate:
    strategy:
      matrix:
        python-version:
          - "3.11"
          - "3.12"
"""
        self.assertEqual(
            pr_review_gate._python_versions_from_validate_workflow(text),
            ("3.11", "3.12"),
        )

    def test_ignores_nested_validate_and_step_python_version(self) -> None:
        text = """jobs:
  docs:
    steps:
      - with:
          validate:
            python-version: ["3.9"]
  validate:
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "${{ matrix.python-version }}"
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
"""
        self.assertEqual(
            pr_review_gate._python_versions_from_validate_workflow(text),
            ("3.11", "3.12"),
        )

    def test_reads_inline_python_matrix_from_validate_job(self) -> None:
        text = """jobs:
  validate:
    strategy:
      matrix:
        python-version: ["3.11", "3.13"]
"""
        self.assertEqual(
            pr_review_gate._python_versions_from_validate_workflow(text),
            ("3.11", "3.13"),
        )

    def test_custom_validate_job_name_fails_closed(self) -> None:
        text = """jobs:
  validate:
    name: Tests (${{ matrix.python-version }})
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
"""
        with self.assertRaisesRegex(
            pr_review_gate.GateInputError, "custom name"
        ):
            pr_review_gate._python_versions_from_validate_workflow(text)

    def test_falls_back_only_for_grabowski_when_matrix_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            self.assertEqual(
                pr_review_gate.expected_check_names_for_repo(
                    Path(raw), repo_name="heimgewebe/grabowski"
                ),
                ("validate (3.10)", "validate (3.12)"),
            )

    def test_foreign_repo_without_matrix_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(
                pr_review_gate.GateInputError, "cannot derive expected checks"
            ):
                pr_review_gate.expected_check_names_for_repo(
                    Path(raw), repo_name="heimgewebe/schauwerk"
                )

    def test_invalid_or_duplicate_matrix_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(
                pr_review_gate,
                "_required_check_catalog_text_at_revision",
                return_value=None,
            ), mock.patch.object(
                pr_review_gate,
                "_workflow_text_at_revision",
                return_value='''jobs:
  validate:
    strategy:
      matrix:
        python-version: ["3.11", "${{ matrix.python }}"]
''',
            ):
                with self.assertRaisesRegex(
                    pr_review_gate.GateInputError, "invalid Python matrix"
                ):
                    pr_review_gate.expected_check_names_for_repo(
                        repo,
                        repo_name="heimgewebe/schauwerk",
                        head_sha="a" * 40,
                    )

    def test_workflow_is_read_from_exact_policy_revision(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            workflow = '''jobs:
  validate:
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
'''
            with mock.patch.object(
                pr_review_gate,
                "_required_check_catalog_text_at_revision",
                return_value=None,
            ) as read_catalog, mock.patch.object(
                pr_review_gate,
                "_workflow_text_at_revision",
                return_value=workflow,
            ) as read_workflow:
                result = pr_review_gate.expected_check_names_for_repo(
                    repo,
                    repo_name="heimgewebe/schauwerk",
                    head_sha="a" * 40,
                    base_sha="b" * 40,
                )
            self.assertEqual(result, ("validate (3.11)", "validate (3.12)"))
            self.assertEqual(
                read_catalog.call_args_list,
                [
                    mock.call(repo, "a" * 40, repo_name="heimgewebe/schauwerk"),
                    mock.call(repo, "b" * 40, repo_name="heimgewebe/schauwerk"),
                ],
            )
            read_workflow.assert_called_once_with(
                repo, "b" * 40, repo_name="heimgewebe/schauwerk"
            )

    def test_tracked_text_distinguishes_missing_file_from_read_failure(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(pr_review_gate, "_run_bytes", return_value=b""):
                self.assertIsNone(
                    pr_review_gate._tracked_text_at_revision(
                        repo, "a" * 40, ".github/example.json"
                    )
                )
            with mock.patch.object(
                pr_review_gate, "_run_bytes", return_value=b"100644 blob deadbeef\t.github/example.json\0"
            ), mock.patch.object(
                pr_review_gate, "_run_text", side_effect=RuntimeError("git read failed")
            ):
                with self.assertRaisesRegex(RuntimeError, "git read failed"):
                    pr_review_gate._tracked_text_at_revision(
                        repo, "a" * 40, ".github/example.json"
                    )

    def test_remote_sha_fallback_preserves_base_policy_when_local_objects_are_missing(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            head_catalog = '{"schema_version":1,"required_checks":["weak"]}'
            base_catalog = '{"schema_version":1,"required_checks":["ci","Web E2E"]}'
            with mock.patch.object(
                pr_review_gate,
                "_run_bytes",
                side_effect=RuntimeError("local object missing"),
            ), mock.patch.object(
                pr_review_gate,
                "_github_tracked_text_at_revision",
                side_effect=[head_catalog, base_catalog],
            ) as remote_read:
                result = pr_review_gate.expected_check_names_for_repo(
                    repo,
                    repo_name="heimgewebe/weltgewebe",
                    head_repo_name="contributor/weltgewebe",
                    head_sha="a" * 40,
                    base_sha="b" * 40,
                )
            self.assertEqual(result, ("ci", "Web E2E"))
            self.assertEqual(
                remote_read.call_args_list,
                [
                    mock.call(
                        repo,
                        repo_name="contributor/weltgewebe",
                        revision="a" * 40,
                        path=pr_review_gate.REQUIRED_CHECK_CATALOG_PATH,
                    ),
                    mock.call(
                        repo,
                        repo_name="heimgewebe/weltgewebe",
                        revision="b" * 40,
                        path=pr_review_gate.REQUIRED_CHECK_CATALOG_PATH,
                    ),
                ],
            )

    def test_local_missing_file_does_not_consult_github_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            with mock.patch.object(
                pr_review_gate, "_run_bytes", return_value=b""
            ), mock.patch.object(
                pr_review_gate, "_github_tracked_text_at_revision"
            ) as remote_read:
                self.assertIsNone(
                    pr_review_gate._tracked_text_at_revision(
                        repo,
                        "a" * 40,
                        ".github/example.json",
                        repo_name="heimgewebe/grabowski",
                    )
                )
            remote_read.assert_not_called()

    def test_github_tracked_file_fallback_is_exact_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            path = ".github/example.json"
            revision = "a" * 40
            text = '{"ok":true}\n'
            payload_bytes = text.encode("utf-8")
            blob_sha = hashlib.sha1(
                f"blob {len(payload_bytes)}\0".encode("ascii") + payload_bytes
            ).hexdigest()
            payload = {
                "type": "file",
                "path": path,
                "encoding": "base64",
                "content": base64.b64encode(payload_bytes).decode("ascii"),
                "size": len(payload_bytes),
                "sha": blob_sha,
            }
            ok = "HTTP/2.0 200 OK\nContent-Type: application/json\n\n" + json.dumps(payload)
            with mock.patch.object(pr_review_gate, "_run_text", return_value=ok):
                self.assertEqual(
                    pr_review_gate._github_tracked_text_at_revision(
                        repo,
                        repo_name="heimgewebe/grabowski",
                        revision=revision,
                        path=path,
                    ),
                    text,
                )

            not_found = "HTTP/2.0 404 Not Found\n\n{\"message\":\"Not Found\"}"
            commit_ok = (
                "HTTP/2.0 200 OK\nContent-Type: application/json\n\n"
                + json.dumps({"sha": revision})
            )
            with mock.patch.object(
                pr_review_gate, "_run_text", side_effect=[not_found, commit_ok]
            ):
                self.assertIsNone(
                    pr_review_gate._github_tracked_text_at_revision(
                        repo,
                        repo_name="heimgewebe/grabowski",
                        revision=revision,
                        path=path,
                    )
                )

            with mock.patch.object(pr_review_gate, "_run_text", return_value=not_found):
                with self.assertRaisesRegex(RuntimeError, "revision is not resolvable"):
                    pr_review_gate._github_tracked_text_at_revision(
                        repo,
                        repo_name="heimgewebe/grabowski",
                        revision=revision,
                        path=path,
                    )

            server_error = "HTTP/2.0 500 Internal Server Error\n\n{}"
            with mock.patch.object(pr_review_gate, "_run_text", return_value=server_error):
                with self.assertRaisesRegex(RuntimeError, "HTTP 500"):
                    pr_review_gate._github_tracked_text_at_revision(
                        repo,
                        repo_name="heimgewebe/grabowski",
                        revision=revision,
                        path=path,
                    )

            mismatched = dict(payload)
            mismatched["path"] = ".github/other.json"
            bad_path = (
                "HTTP/2.0 200 OK\nContent-Type: application/json\n\n"
                + json.dumps(mismatched)
            )
            with mock.patch.object(pr_review_gate, "_run_text", return_value=bad_path):
                with self.assertRaisesRegex(RuntimeError, "exact file"):
                    pr_review_gate._github_tracked_text_at_revision(
                        repo,
                        repo_name="heimgewebe/grabowski",
                        revision=revision,
                        path=path,
                    )

    def test_evaluation_uses_supplied_target_check_names(self) -> None:
        state = {
            "repoName": "heimgewebe/schauwerk",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "legacy unit seam without live PR diff",
            "pr": {
                "number": 72,
                "state": "OPEN",
                "isDraft": False,
                "mergeStateStatus": "CLEAN",
                "mergeable": "MERGEABLE",
                "headRefOid": "a" * 40,
                "baseRefOid": "b" * 40,
                "changedFiles": 1,
                "additions": 1,
                "deletions": 0,
                "files": [{"path": "docs/note.md"}],
                "reviews": [],
                "latestReviews": [],
                "comments": [],
            },
            "checks": [
                {"bucket": "pass", "name": "validate (3.11)"},
                {"bucket": "pass", "name": "validate (3.12)"},
            ],
            "reviewComments": [],
        }
        review = {
            "schema_version": 1,
            "kind": "grabowski_self_review",
            "review_mode": "critical_diff_review",
            "verdict": "PASS",
            "repo": "heimgewebe/schauwerk",
            "pr": 72,
            "head_sha": "a" * 40,
            "base_sha": "b" * 40,
            "reviewed_files": ["docs/note.md"],
            "review_focus": ["correctness", "regression_risk", "tests", "security", "integration"],
            "diff_reviewed": True,
            "all_findings_triaged": True,
            "review_iterations": [{"n": 1, "summary": "reviewed", "material_findings": 0}],
            "stop_reason": "clean_pass",
            "findings": [],
            "material_findings_remaining": 0,
            "material_findings_after_first_review": 0,
            "uncertainty": 0.1,
        }
        result = pr_review_gate.evaluate_review_gate(
            state,
            self_review=review,
            expected_check_names=("validate (3.11)", "validate (3.12)"),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(
            result["check_policy"]["expected_check_names"],
            ["validate (3.11)", "validate (3.12)"],
        )

    def test_gegner_bootstrap_requires_actual_pytest_check(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                return_value=None,
            ) as read_catalog, mock.patch.object(
                pr_review_gate, "_workflow_text_at_revision",
                side_effect=AssertionError("must use source-owned required check"),
            ):
                names = pr_review_gate.expected_check_names_for_repo(
                    Path(raw), repo_name="heimgewebe/gegner",
                    head_sha="a" * 40, base_sha="b" * 40,
                )
            self.assertEqual(names, ("pytest",))
            self.assertEqual(read_catalog.call_count, 2)

    def test_gegner_head_cannot_replace_bootstrap_or_fake_green_check(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with mock.patch.object(
                pr_review_gate, "_required_check_catalog_text_at_revision",
                side_effect=['{"schema_version":1,"required_checks":["fake-green"]}', None],
            ):
                names = pr_review_gate.expected_check_names_for_repo(
                    Path(raw), repo_name="heimgewebe/gegner",
                    head_sha="a" * 40, base_sha="b" * 40,
                )
            self.assertEqual(names, ("pytest",))
        state = {
            "repoName": "heimgewebe/gegner",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "isolated required-check evaluator fixture",
            "pr": {
                "number": 3, "state": "OPEN", "isDraft": False,
                "mergeStateStatus": "CLEAN", "mergeable": "MERGEABLE",
                "headRefOid": "a" * 40, "baseRefOid": "b" * 40,
                "changedFiles": 1, "additions": 1, "deletions": 0,
                "files": [{"path": "README.md"}],
                "reviews": [], "latestReviews": [], "comments": [],
            },
            "checks": [],
            "reviewComments": [],
        }
        bad_checks = [
            [],
            [{"name": "fake-green", "bucket": "pass"}],
            [{"name": "pytest", "bucket": "failure"}],
            [{"name": "pytest", "bucket": "pending"}],
            [{"name": "pytest", "bucket": "skipping"}],
            [{"name": "pytest", "bucket": "pass"}, {"name": "pytest", "bucket": "failure"}],
        ]
        for checks in bad_checks:
            with self.subTest(checks=checks):
                state["checks"] = checks
                result = pr_review_gate.evaluate_review_gate(
                    state, expected_check_names=names,
                )
                self.assertEqual(result["verdict"], "BLOCK")
                self.assertIn(
                    "expected check(s) missing or non-green: pytest",
                    result["failures"],
                )
        state["checks"] = [{"name": "pytest", "bucket": "pass"}]
        good = pr_review_gate.evaluate_review_gate(
            state, expected_check_names=names,
        )
        self.assertNotIn(
            "expected check(s) missing or non-green: pytest", good["failures"],
        )


if __name__ == "__main__":
    unittest.main()
