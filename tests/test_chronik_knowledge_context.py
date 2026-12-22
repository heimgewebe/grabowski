"""Chronik knowledge.ledger in the read-only search adapter and the agent bootstrap."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import grabowski_chronik_full_search as search  # noqa: E402


def knowledge_event(n: int, **subject):
    return {
        "event_id": "sha256:" + format(n, "x") * 64,
        "kind": "knowledge.insight.published.v1",
        "ts": f"2026-11-0{n}T10:00:00Z",
        "knowledge_type": "root_cause", "epistemic_status": "confirmed",
        "statement": f"Cause number {n}.",
        "evidence_refs": [f"github:heimgewebe/grabowski#{n}"],
        "subject": {"repo": "heimgewebe/grabowski", **subject},
        "source": {"system": "claude-code", "component": "test"},
        "relations": [],
        "private_payload": "MUST_NOT_LEAK",
    }


def knowledge_payload(items):
    return {
        "schema_version": "chronik-knowledge-search.v1",
        "historical_only": True, "matching_count": len(items),
        "returned": len(items), "has_more": False,
        "events": items,
        "ledger_snapshot": {
            "domain": "knowledge.ledger", "integrity_valid": True,
            "record_count": 100, "sha256": "e" * 64, "complete_bytes": 1,
        },
    }


class KnowledgeQueryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "tools").mkdir()
        (root / "tools/knowledge_ledger.py").write_text("# fixture\n", encoding="utf-8")
        (root / "data").mkdir()
        self.config = {
            "available": True, "repository": str(root),
            "python": sys.executable, "data_dir": str(root / "data"),
        }
        self.payload = knowledge_payload(
            [{"event": knowledge_event(1), "superseded_by": []}])
        self.calls = []

    def execute(self, argv, cwd):
        self.calls.append(argv)
        return {"returncode": 0, "stdout": json.dumps(self.payload)}

    def run_query(self, **selectors):
        return search.knowledge_query(
            selectors=selectors or {"repo": "heimgewebe/grabowski"},
            limit=5, configuration=self.config, executor=self.execute)

    def test_rejected_knowledge_cursor_requires_unambiguous_reader_error(self):
        from unittest.mock import Mock

        message = "chronik-knowledge: ValueError: invalid or stale knowledge cursor\n"
        cursor = "a" * 64 + ":10"
        result = dict(returncode=2, stdout="", stderr=message, timed_out=False,
                      stdout_truncated=False, stderr_truncated=False)
        for snapshot in (False, True):
            self.config["snapshot_only"] = snapshot
            for change, marker, exact in (
                ({}, cursor, True),
                ({"stderr": "chronik-knowledge: ValueError: knowledge cursor past end\n"}, cursor, True),
                ({}, "", False),
                ({"returncode": 1}, cursor, False),
                ({"timed_out": True}, cursor, False),
                ({"stdout_truncated": True}, cursor, False),
                ({"stderr_truncated": True}, cursor, False),
                ({"stdout": "partial"}, cursor, False),
                ({"stderr": message + "private-marker"}, cursor, False),
            ):
                with self.subTest(snapshot=snapshot, change=change, marker=marker):
                    execute = Mock(return_value={**result, **change})
                    page = search.knowledge_query(
                        selectors={"repo": "heimgewebe/grabowski", "cursor": marker},
                        limit=5, configuration=self.config, executor=execute,
                    )
                    execute.assert_called_once()
                    self.assertFalse(page["available"])
                    self.assertEqual(page["events"], [])
                    self.assertEqual(page["failure_code"], "chronik_knowledge_cursor_rejected"
                                     if exact else "chronik_knowledge_cli_failed")
                    self.assertEqual("next_action" in page, exact)
                    self.assertNotIn("private-marker", json.dumps(page))
                    self.assertNotIn(cursor, json.dumps(page))

    def test_snapshot_uses_validated_selectors_and_same_contract(self):
        self.config = {"snapshot_only": True}
        result = self.run_query(keyword="--help")
        self.assertTrue(result["available"])
        self.assertEqual(json.loads(self.calls[0][0]), {"keyword": "--help", "limit": 5})
        self.payload["ledger_snapshot"]["integrity_valid"] = False
        self.assertEqual(self.run_query()["failure_code"], "chronik_knowledge_contract_failed")
        with self.assertRaises(ValueError):
            self.run_query(keyword="foo", event_id=knowledge_event(1)["event_id"])

    def test_snapshot_is_isolated_and_fails_closed(self):
        from unittest.mock import patch
        import grabowski_agent_sandbox as sandbox

        home = Path(self.tmp.name)
        root = home / ".local/state/chronik-readonly"
        root.mkdir(parents=True, mode=0o700)
        reader = root / "snapshot-1/reader"
        reader.mkdir(parents=True)
        (reader / "knowledge_ledger.py").touch()
        (root / "reader-python313").mkdir()
        (root / "current").mkdir()
        ledger = root / "current/knowledge.ledger.jsonl"
        ledger.touch()
        with patch.object(Path, "home", return_value=home), patch.object(
            sandbox, "require_bwrap", return_value=Path("/usr/bin/bwrap")
        ):
            cmd = search.snapshot_search_argv('{"keyword":"diagnose","limit":1}')
            self.assertIn("--unshare-net", cmd)
            self.assertNotIn("--bind", cmd)
            self.assertIn("--ro-bind", cmd)
            self.assertIn("-I", cmd)
            self.assertLess(cmd[-3].index("CHRONIK_DATA_DIR"), cmd[-3].index("import knowledge_ledger"))
            ledger.unlink()
            ledger.symlink_to(reader / "knowledge_ledger.py")
            with self.assertRaises(ValueError):
                search.snapshot_search_argv("{}")
            (root / "snapshot-2/reader").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                search.snapshot_search_argv("{}")

    def test_related_diagnostics_keep_exact_counts_filters_and_separate_proof(self):
        for phrase, term in (
            ("Python Interpreter inkompatibel", "Python-ABI"),
            ("Missing Python module", "ModuleNotFoundError"),
            ("Previous Chronik deployment", "release"),
        ):
            self.calls.clear()
            result = self.run_query(keyword=phrase, host="heim-pc")
            self.assertEqual(len(self.calls), 2)
            self.assertEqual(result["query"]["keyword"], phrase)
            self.assertEqual(result["matching_count"], 1)
            related = result["related_search"]
            self.assertEqual(related["query"]["keyword"], term)
            self.assertEqual(related["query"]["host"], "heim-pc")
            self.assertEqual(self.calls[-1][-1], "20")
            self.assertNotEqual(result["result_sha256"], related["source_sha256"])
        self.assertEqual(related["query"]["repo"], "heimgewebe/chronik")

    def test_no_expansion_for_unrelated_phrase_or_incompatible_repo(self):
        self.assertNotIn("related_search", self.run_query(keyword="semantische Wissenssuche"))
        self.assertNotIn("related_search", self.run_query(
            keyword="previous Chronik release", repo="heimgewebe/bureau",
        ))
        self.assertEqual(len(self.calls), 2)

    def test_related_hints_are_bounded_and_exclude_literal_duplicates(self):
        def execute(argv, cwd):
            if "Python-ABI" not in argv:
                return self.execute(argv, cwd)
            rows = []
            for n in range(1, 6):
                event = knowledge_event(n)
                event["statement"] = "Python-ABI mismatch with CPython 3.12"
                rows.append({"event": event, "superseded_by": []})
            return {"returncode": 0, "stdout": json.dumps(knowledge_payload(rows))}
        result = search.knowledge_query(
            selectors={"keyword": "Python ABI mismatch"}, limit=6,
            configuration=self.config, executor=execute,
        )
        related = result["related_search"]
        self.assertFalse(related["complete"])
        self.assertEqual(len(related["hints"]), 3)
        self.assertNotIn(knowledge_event(1)["event_id"], [i["event_id"] for i in related["hints"]])
        self.assertNotIn("MUST_NOT_LEAK", json.dumps(related))

    def test_diagnostic_context_outranks_mentions(self):
        rows = []
        for n, statement in enumerate((
            "Audit count for ModuleNotFoundError in Python. Another unrelated import failed",
            "Python job failed with ModuleNotFoundError for yaml",
            "Python scheiterte mit ModuleNotFoundError im Modul yaml",
        ), 1):
            event = knowledge_event(n)
            event["statement"] = statement
            rows.append({"event": event, "superseded_by": []})
        result = search._related_hints({
            **knowledge_payload(rows), "query": {"keyword": "ModuleNotFoundError"},
            "available": True, "result_sha256": "a" * 64,
        }, set())
        self.assertEqual(result["hints"][0]["event_id"], knowledge_event(2)["event_id"])

        self.assertEqual(result["hints"][1]["event_id"], knowledge_event(3)["event_id"])

    def test_release_inflection_and_independent_hint_window(self):
        for phrase in ("vorherige Chronik Version", "letzten Release", "vorheriger Release"):
            self.calls.clear()
            result = self.run_query(repo="heimgewebe/chronik", keyword=phrase)
            self.assertEqual(result["related_search"]["query"]["keyword"], "release")
            self.assertEqual(self.calls[-1][-1], "20")

    def test_topic_hints_need_scope_context_and_uncontested_claims(self):
        for phrase, target in (("Backup wiederherstellen", "restore"),
                               ("Wieso scheiterte das Deployment?", "blockiert")):
            self.assertIsNone(search._related_query({"keyword": phrase}))
            query = search._related_query({"keyword": phrase, "repo": "a/b"})
            self.assertEqual(query["keyword"], target)
            entry = knowledge_event(1)
            entry["statement"] = target + " Farben"
            row = {"event": entry, "superseded_by": []}
            data = dict(available=True, query=query, events=[row], result_sha256="a"*64,
                        matching_count=1, returned=1, ledger_snapshot={})
            self.assertEqual(search._related_hints(data, set())["hints"], [])
            entry["statement"] = target + " Release Restic"
            self.assertEqual(len(search._related_hints(data, set())["hints"]), 1)
            row["refuted_by"] = [knowledge_event(2)["event_id"]]
            self.assertEqual(search._related_hints(data, set())["hints"], [])

    def test_scope_and_counterevidence_propagate(self):
        row = self.payload["events"][0]
        row["event"]["subject"].update(pr_number=315, service="reader", task_id="T1")
        row["refuted_by"] = [knowledge_event(2)["event_id"]]
        scoped = dict(repo="heimgewebe/grabowski", pr_number=315, service="reader", task_id="T1")
        result = self.run_query(**scoped)
        self.assertEqual(result["events"][0]["refuted_by"], row["refuted_by"])
        self.assertIn("315", self.calls[0])
        self.assertFalse(self.run_query(**{**scoped, "task_id": "other"})["available"])
        self.payload.update(hidden_refuted=0, hidden_superseded=0)
        self.assertFalse(self.run_query(**scoped, current_only=True)["available"])
        row["refuted_by"] = ["malformed"]
        self.assertFalse(self.run_query(**scoped)["available"])

    def test_related_outage_preserves_literal_observation(self):
        def execute(argv, cwd):
            if "Python-ABI" in argv:
                return {"returncode": 1}
            return self.execute(argv, cwd)
        result = search.knowledge_query(
            selectors={"keyword": "Python ABI mismatch"}, limit=3,
            configuration=self.config, executor=execute,
        )
        self.assertTrue(result["available"])
        self.assertEqual(result["returned"], 1)
        self.assertFalse(result["related_search"]["available"])

    def test_valid_result_is_bound_to_knowledge_snapshot(self):
        result = self.run_query()
        self.assertTrue(result["available"])
        self.assertEqual(result["ledger_snapshot"]["domain"], "knowledge.ledger")
        self.assertEqual(len(result["result_sha256"]), 64)
        argv = self.calls[0]
        self.assertTrue(argv[1].endswith("tools/knowledge_ledger.py"))
        self.assertEqual(argv[argv.index("--repo") + 1], "heimgewebe/grabowski")
        self.assertEqual(argv[argv.index("--limit") + 1], "5")

    def test_component_filter_is_passed_to_chronik_cli(self):
        result = self.run_query(
            repo="heimgewebe/grabowski", component="repoground-postmerge")
        self.assertTrue(result["available"])
        argv = self.calls[0]
        self.assertEqual(
            argv[argv.index("--component") + 1], "repoground-postmerge")
        self.assertEqual(
            argv[argv.index("--repo") + 1], "heimgewebe/grabowski")

    def test_current_only_requires_truthful_coverage(self):
        for hidden in (None, True, -1):
            self.payload["hidden_superseded"] = hidden
            self.assertFalse(self.run_query(host="heim-pc", current_only=True)["available"])
        self.payload["hidden_superseded"] = 0
        self.payload["events"][0]["superseded_by"] = [knowledge_event(2)["event_id"]]
        self.assertFalse(self.run_query(host="heim-pc", current_only=True)["available"])

    def test_native_knowledge_filters_are_passed_through(self):
        self.payload["hidden_superseded"] = 2
        self.payload["hidden_refuted"] = 1
        filters = {
            "repo": "heimgewebe/grabowski",
            "epistemic_status": "confirmed",
            "since": "2026-11-01T00:00:00Z",
            "until": "2026-12-01T00:00:00Z",
            "current_only": True,
        }
        result = self.run_query(**filters)
        self.assertTrue(result["available"])
        self.assertEqual(result["query"], filters)
        self.assertEqual(result["hidden_superseded"], 2)
        argv = self.calls[0]
        for name in ("epistemic_status", "since", "until"):
            flag = "--" + name.replace("_", "-")
            self.assertEqual(argv[argv.index(flag) + 1], filters[name])
        self.assertIn("--current-only", argv)
        self.assertEqual(argv[argv.index("--current-only") + 1], "--limit")

    def test_current_only_is_a_boolean_switch(self):
        self.run_query(repo="heimgewebe/grabowski", current_only=False)
        self.assertNotIn("--current-only", self.calls[0])
        with self.assertRaisesRegex(ValueError, "boolean"):
            self.run_query(current_only="false")
        with self.assertRaisesRegex(ValueError, "at least one"):
            self.run_query(current_only=False)

    def test_exact_lookup_preserves_native_successors_and_snapshot(self):
        item = self.payload["events"][0]
        eid = item["event"]["event_id"]
        successor = knowledge_event(2)["event_id"]
        self.payload = {
            **item, "found": True, "event_id": eid, "historical_only": True,
            "superseded_by": [successor], "ledger_snapshot": self.payload["ledger_snapshot"],
        }
        result = self.run_query(event_id=eid)
        self.assertEqual(self.calls[0][-3:], ["get", "--event-id", eid])
        self.assertEqual(result["events"][0]["superseded_by"], [successor])
        self.assertEqual(result["ledger_snapshot"], self.payload["ledger_snapshot"])
        for drift in ({"event_id": successor}, {"event": knowledge_event(2)},
                      {"superseded_by": [eid]}, {"superseded_by": ["invalid"]},
                      {"historical_only": False}, {"ledger_snapshot": {}}):
            with self.subTest(drift=drift):
                original = self.payload
                self.payload = {**original, **drift}
                self.assertFalse(self.run_query(event_id=eid)["available"])
                self.payload = original

    def test_only_bound_absence_is_a_miss(self):
        eid = knowledge_event(1)["event_id"]
        self.payload = {
            "found": False, "event_id": eid, "event": None, "historical_only": True,
            "superseded_by": [], "ledger_snapshot": self.payload["ledger_snapshot"],
        }
        for rc in (3, 0, 1, True):
            with self.subTest(rc=rc):
                self.execute = lambda argv, cwd: {"returncode": rc, "stdout": json.dumps(self.payload)}
                result = self.run_query(event_id=eid)
                self.assertEqual(result["available"], rc == 3)
                if rc == 3:
                    self.assertEqual(result["matching_count"], 0)

    def test_exact_lookup_never_drops_filters(self):
        for selectors in ({"event_id": "sha256:abc"}, {"current_only": True},
                          {"event_id": knowledge_event(1)["event_id"], "repo": "a/b"}):
            with self.assertRaises(ValueError):
                self.run_query(**selectors)
        self.assertEqual(self.calls, [])

    def test_wrong_domain_or_invalid_integrity_is_a_gap(self):
        self.payload["ledger_snapshot"]["domain"] = "agent.ledger"
        self.assertEqual(self.run_query()["failure_code"],
                         "chronik_knowledge_contract_failed")
        self.payload["ledger_snapshot"]["domain"] = "knowledge.ledger"
        self.payload["ledger_snapshot"]["integrity_valid"] = False
        self.assertFalse(self.run_query()["available"])

    def test_cli_failure_and_bad_selectors(self):
        self.execute = lambda argv, cwd: {"returncode": 2, "stdout": ""}
        self.assertEqual(self.run_query()["failure_code"], "chronik_knowledge_cli_failed")
        with self.assertRaises(ValueError):
            search.knowledge_query(selectors={"run_id": "x"}, configuration=self.config,
                                   executor=self.execute)
        with self.assertRaises(ValueError):
            search.knowledge_query(selectors={"repo": ""}, configuration=self.config,
                                   executor=self.execute)

    def test_invalid_selector_is_reported_with_allowed_values(self):
        message = ("unsupported knowledge type 'cause'; expected one of: decision, "
                   "observation, open_problem")
        self.execute = lambda argv, cwd: {
            "returncode": 2, "stdout": "", "timed_out": False, "stdout_truncated": False,
            "stderr_truncated": False,
            "stderr": "chronik-knowledge: ValueError: " + message + "\n"}
        result = self.run_query(knowledge_type="cause")
        self.assertFalse(result["available"])
        self.assertEqual(result["failure_code"], "chronik_knowledge_invalid_selector")
        self.assertEqual(result["detail"], message)
        # Truncated or unrelated stderr stays an opaque reader failure.
        self.execute = lambda argv, cwd: {
            "returncode": 2, "stdout": "", "stderr_truncated": True,
            "stderr": "chronik-knowledge: ValueError: unsupported x"}
        self.assertEqual(self.run_query()["failure_code"], "chronik_knowledge_cli_failed")

    def test_ranking_details_and_snapshot_age_are_exposed(self):
        self.payload["keyword_match"] = {"mode": "partial_terms", "terms": ["a", "b"],
                                         "required_terms": 1}
        self.payload["hidden_routine"] = 3
        self.payload["ledger_snapshot"]["latest_event_ts"] = "2000-01-01T00:00:00Z"
        result = self.run_query(keyword="a b")
        self.assertEqual(result["keyword_match"]["mode"], "partial_terms")
        self.assertEqual(result["hidden_routine"], 3)
        self.assertTrue(result["snapshot_freshness"]["stale"])
        self.assertIn("next_action", result["snapshot_freshness"])
        fresh = search.snapshot_freshness(
            {"latest_event_ts": "2026-12-22T10:00:00Z"},
            now=search.datetime(2026, 12, 22, 12, tzinfo=search.timezone.utc).timestamp())
        self.assertEqual(fresh, {"latest_event_ts": "2026-12-22T10:00:00Z",
                                 "age_hours": 2.0, "stale": False})
        self.assertIsNone(search.snapshot_freshness({"latest_event_ts": "2026-12-22T10:00:00"}))
        del self.payload["ledger_snapshot"]["latest_event_ts"]
        self.assertNotIn("snapshot_freshness", self.run_query())

    def test_usage_line_records_selector_names_only_and_writes_no_file(self):
        import io

        result = self.run_query(keyword="secret phrase")
        stream = io.StringIO()
        before = sorted(Path(self.tmp.name).rglob("*"))
        search.record_usage(result, ledger="knowledge.ledger", caller="mcp_tool",
                            selectors={"keyword": "secret phrase", "repo": "",
                                       "current_only": False}, stream=stream)
        text = stream.getvalue()
        self.assertTrue(text.startswith(search.USAGE_LINE_PREFIX))
        line = json.loads(text[len(search.USAGE_LINE_PREFIX):])
        self.assertEqual(line["selectors"], ["keyword"])
        self.assertEqual(line["returned"], 1)
        self.assertTrue(line["available"])
        self.assertNotIn("secret", text)
        self.assertEqual(sorted(Path(self.tmp.name).rglob("*")), before)

        class Broken:
            def write(self, _):
                raise OSError("closed")
        search.record_usage(object(), ledger="x", caller="y", selectors={}, stream=Broken())

    def test_sandbox_admits_only_the_two_read_only_clis(self):
        repo = Path(self.config["repository"])
        data = Path(self.config["data_dir"])
        with self.assertRaisesRegex(ValueError, "identity"):
            search.read_only_search_argv(
                [sys.executable, str(repo / "tools/coding_memory.py")], repo, data)
        self.assertIn("knowledge_ledger.py", search.READ_ONLY_CLIS)
        self.assertIn("chronik_search.py", search.READ_ONLY_CLIS)


class BootstrapKnowledgeContextTests(unittest.TestCase):
    def load_module(self):
        spec = importlib.util.spec_from_file_location(
            f"_agent_bootstrap_knowledge_{id(self)}", ROOT / "src/grabowski_agent_bootstrap.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def run_events(**kwargs):
        return {
            "available": True, "historical_only": True, "search_exhaustive": True,
            "matching_count": 0, "has_more": False, "events": [],
            "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0,
                                "sha256": "c" * 64},
        }

    def test_knowledge_section_orders_current_first_and_hides_private_fields(self):
        module = self.load_module()
        calls = []
        old, new = knowledge_event(1), knowledge_event(2)

        def knowledge(**kwargs):
            calls.append(kwargs)
            return {
                "available": True, "historical_only": True, "matching_count": 2,
                "has_more": False, "result_sha256": "f" * 64,
                "ledger_snapshot": {"integrity_valid": True, "sha256": "e" * 64},
                "events": [
                    {"event": old, "superseded_by": [new["event_id"]]},
                    {"event": new, "superseded_by": []},
                ],
            }

        context = module._chronik_first_context(
            repo="heimgewebe/grabowski", search_fn=self.run_events,
            knowledge_search_fn=knowledge)
        self.assertEqual(calls, [{"repo": "heimgewebe/grabowski", "limit": 20}])
        section = context["knowledge"]
        self.assertEqual(section["status"], "available")
        self.assertEqual([e["event_id"] for e in section["events"]],
                         [new["event_id"], old["event_id"]])
        self.assertEqual(section["snapshot_sha256"], "e" * 64)
        self.assertNotIn("MUST_NOT_LEAK", json.dumps(context))
        self.assertEqual(context["status"], "available")

    def test_target_constraints_and_statement_bound(self):
        module = self.load_module()
        long_event = knowledge_event(3, component="rustdesk", pr_number=7)
        long_event["statement"] = "x" * 2000
        other = knowledge_event(4, component="other", pr_number=7)

        def knowledge(**kwargs):
            return {
                "available": True, "historical_only": True, "matching_count": 2,
                "has_more": False,
                "ledger_snapshot": {"integrity_valid": True, "sha256": "e" * 64},
                "events": [{"event": long_event, "superseded_by": []},
                           {"event": other, "superseded_by": []}],
            }

        section = module._chronik_first_context(
            repo="heimgewebe/grabowski", subject_component="rustdesk", pr_number=7,
            search_fn=self.run_events, knowledge_search_fn=knowledge)["knowledge"]
        self.assertEqual(section["selected_event_count"], 1)
        self.assertEqual(section["discarded_by_target_constraints"], 1)
        self.assertLessEqual(len(section["events"][0]["statement"]),
                             module.KNOWLEDGE_STATEMENT_CHARS)

    def test_pr_filter_pushdown_and_refutation_prevent_wrong_advice(self):
        module = self.load_module()
        old = knowledge_event(1, pr_number=315, task_id="T1")
        old["statement"] = "Intro" + "x" * 590 + "qualification"
        counter = knowledge_event(2)["event_id"]

        def knowledge(**kw):
            self.assertEqual(kw["pr_number"], 315)
            self.assertEqual(kw["task_id"], "T1")
            return {"available": True, "historical_only": True, "matching_count": 1,
                    "ledger_snapshot": {"integrity_valid": True, "sha256": "e" * 64},
                    "events": [{"event": old, "superseded_by": [], "refuted_by": [counter]}]}

        section = module._chronik_knowledge_context(
            repo="heimgewebe/grabowski", host="", subject_component="", task_id="T1",
            pr_number=315, knowledge_search_fn=knowledge)
        row = section["events"][0]
        self.assertEqual(row["refuted_by"], [counter])
        self.assertTrue(row["statement_truncated"])
        self.assertTrue(row["statement"].endswith("qualification"))
        self.assertEqual(module._prior_diagnostic_check(section, task_id="T1"), "")

    def test_component_pushdown_finds_older_incident_past_first_page(self):
        module = self.load_module()
        target = knowledge_event(1, component="repoground-postmerge")
        noise = [knowledge_event(i + 2, component="unrelated")
                 for i in range(24)]
        calls = []

        def knowledge(**kwargs):
            calls.append(kwargs)
            events = [*noise, target]
            if kwargs.get("component"):
                events = [
                    event for event in events
                    if event["subject"].get("component") == kwargs["component"]
                ]
            selected = events[:kwargs["limit"]]
            return {
                "available": True, "historical_only": True,
                "matching_count": len(events),
                "has_more": len(events) > len(selected),
                "ledger_snapshot": {"integrity_valid": True, "sha256": "e" * 64},
                "events": [{"event": event, "superseded_by": []}
                           for event in selected],
            }

        context = module._chronik_first_context(
            repo="heimgewebe/grabowski",
            subject_component="repoground-postmerge",
            search_fn=self.run_events, knowledge_search_fn=knowledge)
        section = context["knowledge"]
        self.assertEqual(calls, [{
            "repo": "heimgewebe/grabowski",
            "component": "repoground-postmerge", "limit": 20,
        }])
        self.assertEqual(section["selected_event_count"], 1)
        self.assertEqual(section["provider_matching_count"], 1)
        self.assertFalse(section["has_more"])
        self.assertEqual(section["events"][0]["event_id"], target["event_id"])

    def test_substantive_findings_precede_routine_operation_events(self):
        module = self.load_module()
        routine = [knowledge_event(n) for n in range(1, 10)]
        for event in routine:
            event["knowledge_type"] = "operation"
            event["epistemic_status"] = "observed"
        cause = knowledge_event(10)
        repair = knowledge_event(11)
        repair["knowledge_type"] = "repair"
        items = routine + [cause, repair]

        def knowledge(**kwargs):
            return {
                "available": True, "historical_only": True,
                "matching_count": len(items), "has_more": False,
                "ledger_snapshot": {"integrity_valid": True, "sha256": "e" * 64},
                "events": [{"event": event, "superseded_by": []} for event in items],
            }

        section = module._chronik_first_context(
            repo="heimgewebe/grabowski", search_fn=self.run_events,
            knowledge_search_fn=knowledge)["knowledge"]
        self.assertEqual(
            [item["event_id"] for item in section["events"][:2]],
            [cause["event_id"], repair["event_id"]],
        )
        self.assertEqual(section["selected_event_count"], module.KNOWLEDGE_CONTEXT_LIMIT)
        self.assertTrue(section["has_more"])
        self.assertEqual(section["context_gap"], "bounded_candidate_page_only")
        self.assertNotIn("MUST_NOT_LEAK", json.dumps(section))

    def test_stale_snapshot_warning_reaches_bootstrap_context(self):
        module = self.load_module()
        freshness = {"latest_event_ts": "2026-12-08T00:00:00Z", "age_hours": 336.0,
                     "stale": True, "next_action": "check import"}

        def knowledge(**kwargs):
            return {
                "available": True, "historical_only": True, "matching_count": 0,
                "has_more": False, "events": [], "snapshot_freshness": freshness,
                "ledger_snapshot": {"integrity_valid": True, "sha256": "e" * 64},
            }

        section = module._chronik_first_context(
            host="heim-pc", search_fn=self.run_events, knowledge_search_fn=knowledge)["knowledge"]
        self.assertEqual(section["status"], "available")
        self.assertEqual(section["context_gap"], "stale_knowledge_snapshot")
        self.assertEqual(section["snapshot_freshness"], freshness)

    def test_bootstrap_run_searches_are_marked_as_bootstrap_usage(self):
        module = self.load_module()
        seen = []

        def run_events(**kwargs):
            seen.append(search.USAGE_CALLER.get())
            return self.run_events(**kwargs)

        module._chronik_first_context(
            host="heim-pc", search_fn=run_events,
            knowledge_search_fn=lambda **kwargs: {"available": False})
        self.assertTrue(seen)
        self.assertEqual(set(seen), {"agent_bootstrap"})
        self.assertEqual(search.USAGE_CALLER.get(), "mcp_tool")

    def test_knowledge_outage_never_changes_run_event_status(self):
        module = self.load_module()

        def broken(**kwargs):
            raise OSError("ledger offline")

        context = module._chronik_first_context(
            host="heim-pc", search_fn=self.run_events, knowledge_search_fn=broken)
        self.assertEqual(context["status"], "available")
        self.assertEqual(context["knowledge"]["status"], "knowledge_context_unavailable")
        self.assertEqual(context["knowledge"]["failure_code"], "OSError")

    def test_injected_run_search_alone_does_not_touch_live_knowledge(self):
        module = self.load_module()
        context = module._chronik_first_context(
            repo="heimgewebe/grabowski", search_fn=self.run_events)
        self.assertEqual(context["knowledge"]["status"], "not_requested")

    def test_unbound_target_stays_skipped(self):
        module = self.load_module()
        context = module._chronik_first_context(
            search_fn=self.run_events, knowledge_search_fn=lambda **kw: 1 / 0)
        self.assertEqual(context["status"], "skipped_unbound_target")
        self.assertNotIn("knowledge", context)


if __name__ == "__main__":
    unittest.main()