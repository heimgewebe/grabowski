from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import pr_review_gate as gate  # noqa: E402
import pr_review_gate_ci as ci  # noqa: E402


REVIEW_FOCUS = ["correctness", "regression_risk", "tests", "security", "integration"]


def _audit(**overrides) -> dict:
    payload = {
        "schema_version": 1,
        "kind": "grabowski_self_review_audit",
        "generated_at": "2026-07-21T00:00:00+00:00",
        "repo": "heimgewebe/grabowski",
        "pr": 42,
        "head_sha": "a" * 40,
        "base_sha": "c" * 40,
        "review_policy_version": ci.evidence_schemas.REVIEW_POLICY_VERSION,
        "diff_sha256": "b" * 64,
        "review_tier": "standard",
        "minimum_review_iterations": 2,
        "actual_review_iterations": 2,
        "all_findings_triaged": True,
        "finding_count": 0,
        "material_findings_after_first_review": 0,
        "material_findings_remaining": 0,
        "uncertainty": 0.1,
        "residual_risk_accepted": False,
        "residual_risk_reason": "private review prose must not enter CI",
        "gate_verdict": "PASS",
        "self_review_gate_valid": True,
        "tuning_signal": "observe",
    }
    payload.update(overrides)
    return payload


def _audit_bytes(**overrides) -> bytes:
    return (json.dumps(_audit(**overrides), indent=2, sort_keys=True) + "\n").encode()


def _pr(**overrides) -> dict:
    payload = {
        "number": 42,
        "state": "OPEN",
        "isDraft": False,
        "headRefOid": "a" * 40,
        "baseRefOid": "c" * 40,
        "changedFiles": 1,
        "additions": 50,
        "deletions": 5,
        "files": [{"path": "src/example.py"}],
    }
    payload.update(overrides)
    return payload


class ReviewEvidenceCiRenameAwareConsumerTests(unittest.TestCase):
    def setUp(self) -> None:
        # Existing REST-only fixtures supply matching records for both witnesses.
        # New adversarial Compare tests below disable this compatibility mock.
        from unittest import mock
        self._pinned_fixture = mock.patch.object(
            ci, "_revision_bound_pr_file_evidence",
            side_effect=lambda repo_name, pr: gate._load_pull_file_evidence(
                Path.cwd(), repo_slug=repo_name, pr=pr["number"]
            ),
        )
        self._pinned_fixture.start()
        self.addCleanup(self._pinned_fixture.stop)

    def test_graphql_only_docs_destination_must_include_critical_rename_source(self):
        from unittest import mock
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        rest = [{
            "path": "docs/ci.md",
            "status": "renamed",
            "previousPath": ".github/workflows/ci.yml",
        }]
        with mock.patch.object(gate, "_load_pull_file_evidence", return_value=rest):
            enriched = ci._require_rename_aware_pr(
                "heimgewebe/grabowski", 42, graphql
            )
        self.assertEqual(graphql["files"], [{"path": "docs/ci.md"}])
        self.assertTrue(enriched["pullFilesEvidenceComplete"])
        complexity = gate.classify_complexity(
            enriched, None, repo_name="heimgewebe/grabowski"
        )
        self.assertEqual("high_critical", complexity["review_tier"])
        self.assertTrue(complexity["high_critical"])
        self.assertGreaterEqual(complexity["minimum_self_review_iterations"], 4)
        self.assertFalse(complexity["independent_review_required"])
        self.assertTrue(any(".github/workflows/ci.yml" in reason for reason in
                            complexity["high_critical_reasons"]))

    def test_rest_docs_rename_preserves_documentation_tier(self):
        from unittest import mock
        graphql = _pr(files=[{"path": "docs/new.md"}])
        rest = [{
            "path": "docs/new.md", "status": "renamed",
            "previousPath": "docs/old.md",
        }]
        with mock.patch.object(gate, "_load_pull_file_evidence", return_value=rest):
            enriched = ci._require_rename_aware_pr(
                "heimgewebe/grabowski", 42, graphql
            )
        complexity = gate.classify_complexity(
            enriched, None, repo_name="heimgewebe/example"
        )
        self.assertEqual("documentation", complexity["review_tier"])
        self.assertFalse(complexity["independent_review_required"])

    def test_missing_incomplete_or_invalid_rest_rename_evidence_fails_closed(self):
        from unittest import mock
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        invalid_cases = (
            None,
            [],
            [{"path": "docs/ci.md"}],
            [{"path": "docs/ci.md", "status": "renamed"}],
            [{"path": "docs/ci.md", "status": "renamed", "previousPath": ""}],
            [{"path": "docs/ci.md", "status": "renamed",
              "previousPath": "../.github/workflows/ci.yml"}],
            [{"path": "docs/ci.md", "status": "invalid"}],
            [{"path": "docs/ci.md", "status": "modified",
              "previousPath": ".github/workflows/ci.yml"}],
            [{"path": "docs/ci.md", "status": "modified"}] * 2,
        )
        for rest in invalid_cases:
            with self.subTest(rest=rest), mock.patch.object(
                gate, "_load_pull_file_evidence", return_value=rest
            ):
                with self.assertRaisesRegex(ci.CiEvidenceError, "rename-aware"):
                    ci._require_rename_aware_pr(
                        "heimgewebe/grabowski", 42, graphql
                    )

    def test_graphql_and_rest_path_identity_must_match(self):
        from unittest import mock
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        with mock.patch.object(
            gate, "_load_pull_file_evidence",
            return_value=[{"path": "docs/other.md", "status": "modified"}],
        ):
            with self.assertRaisesRegex(ci.CiEvidenceError, "rename-aware"):
                ci._require_rename_aware_pr(
                    "heimgewebe/grabowski", 42, graphql
                )

    def test_rest_unavailable_blocks_without_optimistic_graphql_fallback(self):
        from unittest import mock
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        with mock.patch.object(
            gate, "_load_pull_file_evidence",
            side_effect=RuntimeError("HTTP 403"),
        ):
            with self.assertRaisesRegex(ci.CiEvidenceError, "rename-aware"):
                ci._require_rename_aware_pr(
                    "heimgewebe/grabowski", 42, graphql
                )

    def test_incomplete_graphql_page_can_use_full_rest_evidence(self):
        from unittest import mock
        graphql = _pr(changedFiles=2, files=[{"path": "docs/one.md"}])
        rest = [
            {"path": "docs/one.md", "status": "modified"},
            {"path": "docs/two.md", "status": "modified"},
        ]
        with mock.patch.object(gate, "_load_pull_file_evidence", return_value=rest):
            enriched = ci._require_rename_aware_pr(
                "heimgewebe/grabowski", 42, graphql
            )
        self.assertEqual(len(enriched["files"]), 2)

    def test_a_b_a_stale_rest_same_path_added_must_not_downgrade_critical_rename(self):
        # A currently renames a signed workflow out to docs; B was a plain
        # added docs file. REST may still expose B after the PR returned to A.
        # Both snapshots contain the *same destination* and changedFiles=1.
        from unittest import mock
        self._pinned_fixture.stop()
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        stale_rest = [{"path": "docs/ci.md", "status": "added"}]
        pinned = {
            "base_commit": {"sha": "c" * 40},
            "commits": [{"sha": "a" * 40}],
            "files": [{
                "filename": "docs/ci.md",
                "status": "renamed",
                "previous_filename": ".github/workflows/ci.yml",
            }],
        }
        with mock.patch.object(
            gate, "_load_pull_file_evidence", return_value=stale_rest
        ), mock.patch.object(ci, "_run_json", return_value=pinned):
            with self.assertRaisesRegex(ci.CiEvidenceError, "drifted"):
                ci._require_rename_aware_pr("heimgewebe/grabowski", 42, graphql)

    def test_revision_bound_compare_rejects_identity_drift_and_missing_metadata(self):
        from unittest import mock
        self._pinned_fixture.stop()
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        rest = [{"path": "docs/ci.md", "status": "modified"}]
        exact = {
            "base_commit": {"sha": "c" * 40},
            "commits": [{"sha": "a" * 40}],
            "files": [{"filename": "docs/ci.md", "status": "modified"}],
        }
        for patched in (
            dict(exact, base_commit={"sha": "d" * 40}),
            dict(exact, commits=[{"sha": "b" * 40}]),
            dict(exact, files=[]),
            dict(exact, files=None),
            dict(exact, files=[{"filename": "docs/ci.md", "status": "renamed"}]),
        ):
            with self.subTest(patched=patched), mock.patch.object(
                gate, "_load_pull_file_evidence", return_value=rest
            ), mock.patch.object(ci, "_run_json", return_value=patched):
                with self.assertRaises(ci.CiEvidenceError):
                    ci._require_rename_aware_pr("heimgewebe/grabowski", 42, graphql)

    def test_revision_bound_compare_accepts_matching_documentation_rename(self):
        from unittest import mock
        self._pinned_fixture.stop()
        graphql = _pr(files=[{"path": "docs/new.md"}])
        rest = [{
            "path": "docs/new.md", "status": "renamed",
            "previousPath": "docs/old.md",
        }]
        exact = {
            "base_commit": {"sha": "c" * 40},
            "commits": [{"sha": "a" * 40}],
            "files": [{
                "filename": "docs/new.md", "status": "renamed",
                "previous_filename": "docs/old.md",
            }],
        }
        with mock.patch.object(
            gate, "_load_pull_file_evidence", return_value=rest
        ), mock.patch.object(ci, "_run_json", return_value=exact):
            enriched = ci._require_rename_aware_pr(
                "heimgewebe/grabowski", 42, graphql
            )
        result = gate.classify_complexity(
            enriched, None, repo_name="heimgewebe/example"
        )
        self.assertEqual("documentation", result["review_tier"])

    def test_attestation_publication_blocks_stale_same_path_rest_origin(self):
        from unittest import mock
        self._pinned_fixture.stop()
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        stale = [{"path": "docs/ci.md", "status": "modified"}]
        exact = {
            "base_commit": {"sha": "c" * 40},
            "commits": [{"sha": "a" * 40}],
            "files": [{
                "filename": "docs/ci.md", "status": "renamed",
                "previous_filename": ".github/workflows/ci.yml",
            }],
        }
        args = ci.build_parser().parse_args([
            "evaluate-comment", "--pr", "42", "--repo-name",
            "heimgewebe/grabowski", "--actor", "writer",
            "--publish-status", "--comment-id", "17",
        ])
        status = ci.build_status_projection(_audit_bytes(
            review_tier="documentation", minimum_review_iterations=1,
            actual_review_iterations=1,
        ))
        with mock.patch.dict(ci.os.environ, {
            "GITHUB_ACTOR": "writer", "REVIEW_GATE_COMMENT_BODY": "fixture",
        }), mock.patch.object(
            ci, "collaborator_permission", return_value="write"
        ), mock.patch.object(
            ci, "load_live_pr", return_value=graphql
        ), mock.patch.object(
            ci, "current_comment_authorization_state",
            return_value=ci.COMMENT_STATE_CURRENT
        ), mock.patch.object(
            ci, "current_diff_sha256s", return_value=("b" * 64,)
        ), mock.patch.object(
            ci, "parse_comment_evidence", return_value=(status, True)
        ), mock.patch.object(
            gate, "_load_pull_file_evidence", return_value=stale
        ), mock.patch.object(
            ci, "_run_json", return_value=exact
        ), mock.patch.object(ci, "publish_commit_status") as published:
            result = ci.evaluate_comment_command(args)
        self.assertEqual(1, result)
        published.assert_called_once()
        self.assertFalse(published.call_args.kwargs["passed"])

    def test_actual_evaluate_comment_never_publishes_optimistic_pass_on_missing_rest(self):
        from unittest import mock
        args = ci.build_parser().parse_args([
            "evaluate-comment", "--pr", "42", "--repo-name",
            "heimgewebe/grabowski", "--actor", "writer",
            "--publish-status", "--comment-id", "17",
        ])
        graphql = _pr(files=[{"path": "docs/ci.md"}])
        projection = ci.build_status_projection(_audit_bytes(
            review_tier="documentation", minimum_review_iterations=1,
            actual_review_iterations=1,
        ))
        # Exercise the actual publication path, not only the REST helper.
        # Path-only, invalid rename metadata, and an authentic critical
        # workflow rename must all deny a documentation-level review PASS.
        blocked_rest_cases = (
            None,
            [{"path": "docs/ci.md"}],
            [{"path": "docs/ci.md", "status": "renamed"}],
            [{"path": "docs/ci.md", "status": "modified",
              "previousPath": ".github/workflows/ci.yml"}],
            [{"path": "docs/ci.md", "status": "renamed",
              "previousPath": ".github/workflows/ci.yml"}],
        )
        with mock.patch.dict(ci.os.environ, {
            "GITHUB_ACTOR": "writer",
            "REVIEW_GATE_COMMENT_BODY": "fixture",
        }), mock.patch.object(
            ci, "collaborator_permission", return_value="write"
        ), mock.patch.object(
            ci, "load_live_pr", return_value=graphql
        ), mock.patch.object(
            ci, "current_comment_authorization_state",
            return_value=ci.COMMENT_STATE_CURRENT
        ), mock.patch.object(
            ci, "current_diff_sha256s", return_value=("b" * 64,)
        ), mock.patch.object(
            ci, "parse_comment_evidence", return_value=(projection, True)
        ), mock.patch.object(ci, "publish_commit_status") as published:
            for rest in blocked_rest_cases:
                with self.subTest(rest=rest), mock.patch.object(
                    gate, "_load_pull_file_evidence", return_value=rest
                ):
                    published.reset_mock()
                    result = ci.evaluate_comment_command(args)
                    self.assertEqual(1, result)
                    published.assert_called_once()
                    self.assertFalse(published.call_args.kwargs["passed"])


class ReviewEvidenceCiProjectionTests(unittest.TestCase):
    def test_projection_strips_private_audit_content(self) -> None:
        audit_bytes = _audit_bytes()
        projection = ci.build_status_projection(audit_bytes)
        rendered = json.dumps(projection, sort_keys=True)

        self.assertNotIn("residual_risk_reason", projection)
        self.assertNotIn("generated_at", projection)
        self.assertNotIn("private review prose", rendered)
        self.assertEqual(projection["audit_sha256"], ci.hashlib.sha256(audit_bytes).hexdigest())

    def test_comment_round_trip_uses_only_sanitized_projection(self) -> None:
        projection = ci.build_status_projection(_audit_bytes())
        comment = f"{ci.COMMENT_PREFIX} {ci.encode_status_projection(projection)}"
        self.assertEqual(ci.parse_comment_status(comment), projection)

    def test_missing_comment_payload_is_rejected(self) -> None:
        with self.assertRaisesRegex(ci.CiEvidenceError, "status evidence is missing"):
            ci.parse_comment_status(ci.COMMENT_PREFIX)

    def test_unknown_projection_fields_are_rejected(self) -> None:
        projection = ci.build_status_projection(_audit_bytes())
        projection["private_note"] = "must not be accepted"
        encoded = base64.b64encode(ci.canonical_status_bytes(projection)).decode()
        with self.assertRaisesRegex(ci.CiEvidenceError, "unknown field"):
            ci.decode_status_projection(encoded)


class ReviewEvidenceCiEvaluationTests(unittest.TestCase):
    def _complexity(self, pr: dict | None = None) -> dict:
        return gate.classify_complexity(
            pr or _pr(),
            None,
            repo_name="heimgewebe/grabowski",
        )

    def test_green_projection_passes_current_head_and_diff(self) -> None:
        projection = ci.build_status_projection(_audit_bytes())
        failures = ci.evaluate_status_projection(
            projection,
            repo_name="heimgewebe/grabowski",
            pr=_pr(),
            diff_sha256="b" * 64,
            complexity=self._complexity(),
        )
        self.assertEqual(failures, [])

    def test_clean_single_standard_and_historical_two_record_projections_pass(self) -> None:
        complexity = self._complexity()
        self.assertEqual(complexity["review_tier"], "standard")
        self.assertEqual(complexity["minimum_self_review_iterations"], 1)
        for depth in (1, 2):
            with self.subTest(depth=depth):
                projection = ci.build_status_projection(_audit_bytes(
                    minimum_review_iterations=depth, actual_review_iterations=depth,
                ))
                self.assertEqual([], ci.evaluate_status_projection(
                    projection, repo_name="heimgewebe/grabowski", pr=_pr(),
                    diff_sha256="b" * 64, complexity=complexity,
                ))

    def test_stale_head_is_blocked(self) -> None:
        projection = ci.build_status_projection(_audit_bytes(head_sha="d" * 40))
        failures = ci.evaluate_status_projection(
            projection,
            repo_name="heimgewebe/grabowski",
            pr=_pr(),
            diff_sha256="b" * 64,
            complexity=self._complexity(),
        )
        self.assertIn("status evidence head_sha mismatch", failures)

    def test_previous_canonical_diff_identity_is_accepted(self) -> None:
        projection = ci.build_status_projection(_audit_bytes(diff_sha256="d" * 64))
        failures = ci.evaluate_status_projection(
            projection,
            repo_name="heimgewebe/grabowski",
            pr=_pr(),
            diff_sha256="b" * 64,
            complexity=self._complexity(),
            equivalent_diff_sha256s=("d" * 64,),
        )
        self.assertNotIn("status evidence diff_sha256 mismatch", failures)

    def test_stale_diff_is_blocked(self) -> None:
        projection = ci.build_status_projection(_audit_bytes(diff_sha256="d" * 64))
        failures = ci.evaluate_status_projection(
            projection,
            repo_name="heimgewebe/grabowski",
            pr=_pr(),
            diff_sha256="b" * 64,
            complexity=self._complexity(),
        )
        self.assertIn("status evidence diff_sha256 mismatch", failures)

    def test_current_diff_sha256s_exposes_v2_and_previous_v1(self) -> None:
        raw = (
            b"index 123456789abcdef..abcdef0123456789 100644\n"
            b"@@ -1 +1 @@ function render()\n-old\n+new\n"
        )
        original = ci._run_bytes
        ci._run_bytes = lambda _argv: raw
        try:
            identities = ci.current_diff_sha256s("heimgewebe/grabowski", 42)
        finally:
            ci._run_bytes = original
        self.assertEqual(identities[0], gate.github_pr_diff_identity_sha256(raw))
        self.assertEqual(identities[1], gate.github_pr_diff_identity_sha256_v1(raw))
        self.assertNotEqual(identities[0], identities[1])

    def test_red_audit_is_blocked(self) -> None:
        projection = ci.build_status_projection(
            _audit_bytes(
                gate_verdict="BLOCK",
                self_review_gate_valid=False,
                tuning_signal="repair_evidence",
            )
        )
        failures = ci.evaluate_status_projection(
            projection,
            repo_name="heimgewebe/grabowski",
            pr=_pr(),
            diff_sha256="b" * 64,
            complexity=self._complexity(),
        )
        self.assertIn("status evidence gate_verdict is not PASS", failures)
        self.assertIn("status evidence self_review_gate_valid is not true", failures)
        self.assertIn("status evidence tuning_signal is not observe", failures)

    def test_current_high_critical_depth_cannot_be_weakened(self) -> None:
        pr = _pr(
            changedFiles=1,
            additions=20,
            deletions=0,
            files=[{"path": "tools/pr_review_gate.py"}],
        )
        projection = ci.build_status_projection(_audit_bytes())
        failures = ci.evaluate_status_projection(
            projection,
            repo_name="heimgewebe/grabowski",
            pr=pr,
            diff_sha256="b" * 64,
            complexity=self._complexity(pr),
        )
        self.assertIn("status evidence minimum review depth is stale or too weak", failures)
        self.assertIn("status evidence review tier is stale or too weak", failures)

    def test_only_write_level_permissions_can_publish(self) -> None:
        for permission in ("admin", "maintain", "write", "push"):
            with self.subTest(permission=permission):
                self.assertTrue(ci.permission_allows_publish(permission))
        for permission in ("read", "pull", "triage", None):
            with self.subTest(permission=permission):
                self.assertFalse(ci.permission_allows_publish(permission))

    def test_latest_authorized_command_wins_without_unauthorized_suppression(self) -> None:
        comments = [
            {
                "id": 10,
                "body": f"{ci.COMMENT_PREFIX} old",
                "user": {"login": "writer"},
            },
            {
                "id": 11,
                "body": f"{ci.COMMENT_PREFIX} malicious",
                "user": {"login": "reader"},
            },
            {
                "id": 12,
                "body": "unrelated comment",
                "user": {"login": "admin"},
            },
            {
                "id": 13,
                "body": f"{ci.COMMENT_PREFIX} newest",
                "user": {"login": "admin"},
            },
        ]
        permissions = {"writer": "write", "reader": "read", "admin": "admin"}
        selected = ci.select_latest_authorized_command_comment_id(
            comments, permission_lookup=permissions.get
        )
        self.assertEqual(selected, 13)

    def test_edited_comment_body_is_rejected_even_with_same_comment_id(self) -> None:
        comments = [
            {
                "databaseId": 25,
                "body": f"{ci.COMMENT_PREFIX} new-payload",
                "author": {"login": "writer"},
            }
        ]
        self.assertFalse(
            ci.command_comment_is_current_and_latest_authorized(
                comments,
                current_comment_id=25,
                current_comment_body=f"{ci.COMMENT_PREFIX} old-payload",
                permission_lookup=lambda actor: "write",
            )
        )
        self.assertTrue(
            ci.command_comment_is_current_and_latest_authorized(
                comments,
                current_comment_id=25,
                current_comment_body=f"{ci.COMMENT_PREFIX} new-payload",
                permission_lookup=lambda actor: "write",
            )
        )

    def test_no_authorized_command_is_fail_closed_for_publication_selection(self) -> None:
        comments = [
            {
                "id": 30,
                "body": f"{ci.COMMENT_PREFIX} invalid",
                "user": {"login": "reader"},
            }
        ]
        selected = ci.select_latest_authorized_command_comment_id(
            comments, permission_lookup=lambda actor: "read"
        )
        self.assertIsNone(selected)

    def test_unauthorized_newer_command_cannot_supersede_authorized_status(self) -> None:
        comments = [
            {
                "id": 20,
                "body": f"{ci.COMMENT_PREFIX} valid",
                "user": {"login": "writer"},
            },
            {
                "id": 21,
                "body": f"{ci.COMMENT_PREFIX} invalid",
                "user": {"login": "reader"},
            },
        ]
        permissions = {"writer": "write", "reader": "read"}
        selected = ci.select_latest_authorized_command_comment_id(
            comments, permission_lookup=permissions.get
        )
        self.assertEqual(selected, 20)


class ReviewEvidenceCiRecursionTests(unittest.TestCase):
    def test_derived_review_status_does_not_block_its_source_gate(self) -> None:
        state = {
            "repoName": "heimgewebe/grabowski",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": gate.SELF_REVIEW_DIFF_BYPASS_REASON,
            "pr": {
                "number": 42,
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
            },
            "checks": [
                {"bucket": "pass", "name": "validate (3.10)"},
                {"bucket": "pass", "name": "validate (3.12)"},
                {"bucket": "fail", "name": ci.STATUS_CONTEXT},
            ],
        }
        review = {
            "schema_version": 1,
            "kind": "grabowski_self_review",
            "review_mode": "critical_diff_review",
            "verdict": "PASS",
            "repo": "heimgewebe/grabowski",
            "pr": 42,
            "head_sha": "a" * 40,
            "base_sha": "b" * 40,
            "reviewed_files": ["docs/note.md"],
            "review_focus": REVIEW_FOCUS,
            "diff_reviewed": True,
            "all_findings_triaged": True,
            "review_iterations": [
                {"n": 1, "summary": "documentation review", "material_findings": 0}
            ],
            "stop_reason": "clean_pass",
            "findings": [],
            "material_findings_remaining": 0,
            "material_findings_after_first_review": 0,
            "uncertainty": 0.1,
        }
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS")


class ReviewEvidenceCiWorkflowContractTests(unittest.TestCase):
    def test_workflow_uses_default_branch_comment_event_and_minimal_permissions(self) -> None:
        text = (ROOT / ".github" / "workflows" / "review-evidence-status.yml").read_text()
        self.assertIn("issue_comment:", text)
        self.assertNotIn("pull_request_target:", text)
        self.assertIn("contents: read", text)
        self.assertIn("pull-requests: read", text)
        self.assertIn("statuses: write", text)
        self.assertIn("evaluate-comment", text)
        self.assertIn("--publish-status", text)
        self.assertIn("author_association", text)
        self.assertIn("OWNER", text)
        self.assertIn("MEMBER", text)
        self.assertIn("COLLABORATOR", text)
        self.assertNotIn("secrets.", text)
        self.assertIn("fetch-depth: 0", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", text)
        self.assertNotIn("ref: ${{ github.event.pull_request.head.sha }}", text)



class ReviewEvidenceOversizedDiffTests(unittest.TestCase):
    @staticmethod
    def _git(repo, *argv):
        import subprocess
        return subprocess.run(["git", *argv], cwd=repo, check=True,
                              capture_output=True).stdout.strip().decode("ascii")

    def _real_pr(self, root):
        repo = Path(root)
        self._git(repo, "init", "-q")
        self._git(repo, "config", "user.email", "fixture@example.invalid")
        self._git(repo, "config", "user.name", "Fixture")
        (repo / "note.txt").write_text("before\n", encoding="utf-8")
        self._git(repo, "add", "note.txt")
        self._git(repo, "commit", "-qm", "base")
        base = self._git(repo, "rev-parse", "HEAD")
        (repo / "note.txt").write_text("after\n", encoding="utf-8")
        self._git(repo, "add", "note.txt")
        self._git(repo, "commit", "-qm", "head")
        head = self._git(repo, "rev-parse", "HEAD")
        return base, head

    def _known_406(self):
        return ci.CiEvidenceError(
            "command failed: gh pr diff: HTTP 406: Sorry, "
            "the diff exceeded the maximum number of lines (20000)"
        )

    def test_known_406_uses_exact_git_commit_diff(self):
        import os
        import tempfile
        import subprocess
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            base, head = self._real_pr(tmp)
            expected_raw = subprocess.run(
                ["git", "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                 "--ignore-submodules=none", "--no-color", base, head, "--"],
                cwd=tmp, check=True, capture_output=True,
            ).stdout
            initial = {"state": "OPEN", "headRefOid": head, "baseRefOid": base,
                       "changedFiles": 1}
            prior = Path.cwd()
            try:
                os.chdir(tmp)
                with mock.patch.object(ci, "_run_bytes", side_effect=self._known_406()), \
                     mock.patch.object(ci, "load_live_pr", return_value=initial), \
                     mock.patch.object(gate, "_load_pull_file_evidence",
                                       return_value=[{"path": "note.txt", "status": "modified"}]):
                    hashes = ci.current_diff_sha256s("heimgewebe/grabowski", 42)
            finally:
                os.chdir(prior)
            expected = tuple(dict.fromkeys((
                gate.github_pr_diff_identity_sha256(expected_raw),
                gate.github_pr_diff_identity_sha256_v1(expected_raw),
            )))
            self.assertEqual(hashes, expected)

    def test_large_inventory_reobservation_and_diff_share_exact_local_contract(self):
        from unittest import mock
        records = [{"path": f"generated/{i:04d}", "status": "added"} for i in range(3001)]
        view = {"number": 254, "state": "OPEN", "baseRefName": "main",
                "url": "https://github.com/heimgewebe/commonworld/pull/254",
                "headRepository": {"nameWithOwner": "heimgewebe/commonworld"},
                "baseRefOid": "a"*40, "headRefOid": "b"*40,
                "changedFiles": len(records),
                "files": [{"path": records[0]["path"], "changeType": "ADDED"}]}
        raw = b"diff --git a/x b/x\n"
        with (mock.patch.object(ci, "load_live_pr", return_value=view),
              mock.patch.object(ci, "_large_pr_local_files", return_value=(records, "a"*40)),
              mock.patch.object(ci, "bound_local_pr_git_diff", return_value=raw),
              mock.patch.object(gate, "_load_pull_file_evidence") as rest):
            state = ci._require_rename_aware_pr("heimgewebe/commonworld", 254, view)
            self.assertEqual(state["files"], records)
            self.assertTrue(state["pullFilesEvidenceComplete"])
            self.assertEqual(ci._bound_oversized_diff("heimgewebe/commonworld", 254), raw)
            rest.assert_not_called()
        with (mock.patch.object(ci, "_large_pr_local_files", return_value=(records, "a"*40)),
              mock.patch.object(ci, "load_live_pr", return_value={**view, "headRefOid": "c"*40})):
            with self.assertRaisesRegex(ci.CiEvidenceError, "changed"):
                ci._require_rename_aware_pr("heimgewebe/commonworld", 254, view)

    def test_empty_successful_provider_diff_is_not_authoritative(self):
        from unittest import mock
        with mock.patch.object(ci, "_run_bytes", return_value=b""):
            with self.assertRaisesRegex(ci.CiEvidenceError, "empty"):
                ci.current_diff_sha256s("heimgewebe/grabowski", 42)

    def test_other_provider_failures_never_trigger_fallback(self):
        from unittest import mock
        messages = ("HTTP 401: invalid credentials", "HTTP 403: forbidden",
                    "HTTP 429: rate limited", "HTTP 406: arbitrary response",
                    "HTTP 406: only a partial diff was returned")
        for message in messages:
            with self.subTest(message=message), \
                 mock.patch.object(ci, "_run_bytes",
                                   side_effect=ci.CiEvidenceError(message)), \
                 mock.patch.object(ci, "load_live_pr") as pr:
                with self.assertRaises(ci.CiEvidenceError):
                    ci.current_diff_sha256s("heimgewebe/grabowski", 42)
                pr.assert_not_called()

    def test_file_limit_marker_requires_actual_file_count_over_cap(self):
        from unittest import mock
        with mock.patch.object(
            ci, "_run_bytes",
            side_effect=ci.CiEvidenceError("HTTP 406: PullRequest.diff too_large"),
        ), mock.patch.object(
            ci, "load_live_pr", return_value={"changedFiles": 100}
        ), mock.patch.object(ci, "_bound_oversized_diff") as fallback:
            with self.assertRaises(ci.CiEvidenceError):
                ci.current_diff_sha256s("heimgewebe/grabowski", 42)
            fallback.assert_not_called()

    def test_fetch_requires_token_and_validated_ref(self):
        from unittest import mock
        repo = Path("/tmp/no-repo-effects")
        with mock.patch.object(ci, "_trusted_revision_git", return_value=b""), \
             mock.patch.dict(ci.os.environ, {"GH_TOKEN": ""}):
            with self.assertRaisesRegex(ci.CiEvidenceError, "token"):
                ci._fetch_exact_review_objects(
                    repo, "heimgewebe/grabowski", 42,
                    base="a" * 40, head="b" * 40, base_ref="main",
                )
        with mock.patch.dict(ci.os.environ, {"GH_TOKEN": "dummy"}):
            with self.assertRaisesRegex(ci.CiEvidenceError, "untrusted"):
                ci._fetch_exact_review_objects(
                    repo, "heimgewebe/../evil", 42,
                    base="a" * 40, head="b" * 40, base_ref="main",
                )

    def test_fetch_binds_head_and_does_not_expose_token_in_argv(self):
        from unittest import mock
        repo = Path("/tmp/no-repo-effects")
        expected_head = "b" * 40
        with mock.patch.dict(ci.os.environ, {"GH_TOKEN": "dummy-secret"}), \
             mock.patch.object(ci, "_trusted_revision_git",
                               side_effect=[b"", expected_head.encode(), b""]) as git, \
             mock.patch.object(ci, "_bounded_git_capture", return_value=b"") as fetch:
            ci._fetch_exact_review_objects(
                repo, "heimgewebe/grabowski", 42,
                base="a" * 40, head=expected_head, base_ref="main",
            )
        self.assertIn("refs/heads/main:refs/review-evidence/base", fetch.call_args.args[0])
        self.assertIn("refs/pull/42/head:refs/review-evidence/head", fetch.call_args.args[0])
        self.assertIn("--no-write-fetch-head", fetch.call_args.args[0])
        self.assertNotIn("dummy-secret", " ".join(fetch.call_args.args[0]))
        self.assertEqual(fetch.call_args.kwargs["env"]["GH_TOKEN"], "dummy-secret")
        self.assertEqual(git.call_count, 3)

    def test_fetch_rejects_mismatching_pinned_head(self):
        from unittest import mock
        with mock.patch.dict(ci.os.environ, {"GH_TOKEN": "dummy"}), \
             mock.patch.object(ci, "_trusted_revision_git",
                               side_effect=[b"", b"f" * 40]), \
             mock.patch.object(ci, "_bounded_git_capture", return_value=b""):
            with self.assertRaisesRegex(ci.CiEvidenceError, "pinned head"):
                ci._fetch_exact_review_objects(
                    Path("/tmp/no-repo-effects"), "heimgewebe/grabowski", 42,
                    base="a" * 40, head="b" * 40, base_ref="main",
                )

    def test_known_406_rejects_unmatched_rest_path(self):
        import os
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            base, head = self._real_pr(tmp)
            state = {"state": "OPEN", "headRefOid": head,
                     "baseRefOid": base, "changedFiles": 1}
            previous = Path.cwd()
            try:
                os.chdir(tmp)
                with mock.patch.object(ci, "_run_bytes", side_effect=self._known_406()), \
                     mock.patch.object(ci, "load_live_pr", return_value=state), \
                     mock.patch.object(gate, "_load_pull_file_evidence",
                                       return_value=[{"path": "wrong.txt", "status": "modified"}]):
                    with self.assertRaises(ci.CiEvidenceError):
                        ci.current_diff_sha256s("heimgewebe/grabowski", 42)
            finally:
                os.chdir(previous)

    def test_known_406_rejects_head_drift_during_local_readback(self):
        import os
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            base, head = self._real_pr(tmp)
            state = {"state": "OPEN", "headRefOid": head,
                     "baseRefOid": base, "changedFiles": 1}
            newer = dict(state, headRefOid="f" * 40)
            previous = Path.cwd()
            try:
                os.chdir(tmp)
                with mock.patch.object(ci, "_run_bytes", side_effect=self._known_406()), \
                     mock.patch.object(ci, "load_live_pr", side_effect=[state, newer]), \
                     mock.patch.object(gate, "_load_pull_file_evidence",
                                       return_value=[{"path": "note.txt", "status": "modified"}]):
                    with self.assertRaises(ci.CiEvidenceError):
                        ci.current_diff_sha256s("heimgewebe/grabowski", 42)
            finally:
                os.chdir(previous)



if __name__ == "__main__":
    unittest.main()
