from __future__ import annotations

import ast
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from grabowski_critical_review_dispatch import maybe_start_claude_review


class CriticalClaudeDispatchTest(unittest.TestCase):
    def test_compatibility_projection_remains_packaged(self):
        raw = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        line = next(line for line in raw.splitlines() if line.startswith("py-modules = "))
        self.assertIn("grabowski_critical_review_dispatch",
                      ast.literal_eval(line.partition("=")[2].strip()))

    def test_session_start_never_dispatches_or_scans_external_reviews(self):
        plans = [
            {"kind": "grabowski_first_party_review_plan",
             "binding": {"review_purpose": "pull_request",
                         "repo": "heimgewebe/grabowski", "pr": 101,
                         "head_sha": "a" * 40, "base_sha": "b" * 40,
                         "diff_sha256": "c" * 64}},
            {"kind": "grabowski_first_party_review_plan",
             "binding": {"review_purpose": "post_merge_release"}},
            {},
        ]
        # These adapters are the real effect and redundant inventory paths
        # of the retired automatic dispatcher. No caller-supplied plan can
        # activate them through the compatibility surface.
        with patch("grabowski_operator_core.grabowski_job_start") as start, \
             patch("grabowski_decision_reviews.reconcile") as reconcile, \
             patch("grabowski_coding_agent_router.canonical_execution_route") as route:
            for plan in plans:
                result = maybe_start_claude_review(plan)
                self.assertEqual(result["state"], "not_applicable")
                self.assertEqual(result["reason"], "external_review_requires_explicit_request")
                self.assertFalse(result["mandatory_external_pass"])
                self.assertFalse(result["independent_review_required"])
                self.assertFalse(result["additional_cost_authorized"])
            start.assert_not_called()
            reconcile.assert_not_called()
            route.assert_not_called()
