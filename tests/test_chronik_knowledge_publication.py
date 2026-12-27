"""Bounded semantic publication adapter: no production ledger effects."""
import asyncio
import importlib.util
import json
from pathlib import Path
import tempfile
import sys
import subprocess
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import grabowski_chronik as chronik


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        repo = root / "chronik"
        (repo / "tools").mkdir(parents=True)
        (repo / "tools" / "knowledge_ledger.py").touch()
        python = root / "python"
        python.touch()
        self.outbox = root / "outbox"
        self.configuration = {
            "available": True, "repository": str(repo),
            "python": str(python), "data_dir": str(root / "ledger"),
        }
        self.record = {
            "record_key": "publication:test",
            "ts": "2026-11-29T10:00:00Z",
            "subject": {"repo": "heimgewebe/grabowski"},
            "knowledge_type": "observation",
            "epistemic_status": "observed",
            "statement": "A bounded test record.",
            "evidence_refs": ["test:publication"],
            "relations": [],
        }
        self.event = None
        self.committed = None
        self.capture_calls = 0

    def capture(self, argv, cwd):
        self.capture_calls += 1
        self.assertEqual(argv[1], "-I")
        self.assertEqual(argv[-2], "--record")
        self.assertEqual(argv[3:5], ["--outbox-root", str(self.outbox)])
        self.assertNotIn(self.record["statement"], " ".join(argv))
        record = json.loads(Path(argv[-1]).read_text())
        self.assertEqual(record["source"], {
            "system": "heimgewebe/grabowski", "component": "operator-knowledge",
        })
        new = self.event is None
        self.event = record
        return {"returncode": 0, "stdout": json.dumps({
            "event_id": record["event_id"], "queued": True, "new": new,
            "ledger_verified": False,
            "path": str(self.outbox / "knowledge" / (record["event_id"][7:] + ".json")),
        })}

    def read(self, argv, cwd):
        identity = argv[-1]
        event = self.committed
        return {"returncode": 0 if event else 3, "stdout": json.dumps({
            "event_id": identity, "found": event is not None, "event": event,
            "historical_only": True, "ledger_snapshot": {
                "domain": "knowledge.ledger", "integrity_valid": True,
                "sha256": "a" * 64,
            },
        })}

    def publish(self, capture=None, read=None):
        return chronik.publish_knowledge(
            self.record, configuration=self.configuration,
            outbox_root=self.outbox, capture_executor=capture or self.capture,
            read_executor=read or self.read,
        )

    def test_pending_then_exact_readback_without_recapture(self):
        receipt = self.publish()
        self.assertEqual(receipt["status"], "queued_unverified")
        self.assertTrue(receipt["queued"])
        self.assertFalse(receipt["ledger_verified"])
        self.assertTrue(receipt["new"])
        self.assertNotIn(self.record["statement"], json.dumps(receipt))
        self.committed = self.event
        result = self.publish()
        self.assertEqual(result["status"], "ledger_verified")
        self.assertTrue(result["ledger_verified"])
        self.assertEqual(result["event_id"], receipt["event_id"])
        self.assertEqual(result["record_sha256"], receipt["record_sha256"])
        self.assertEqual(self.capture_calls, 1)

    def test_pending_replay(self):
        first = self.publish()
        second = self.publish()
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertFalse(second["new"])
        self.assertFalse(second["ledger_verified"])

    def test_committed_conflict_is_not_captured(self):
        self.publish()
        self.committed = {**self.event, "statement": "Different payload."}
        result = self.publish()
        self.assertEqual(result["status"], "identity_conflict")
        self.assertFalse(result["ledger_verified"])
        self.assertEqual(self.capture_calls, 1)

    def test_unavailable_readback_is_not_delivery(self):
        receipt = self.publish(read=lambda *_: {"returncode": 1})
        self.assertEqual(receipt["status"], "queued_readback_unavailable")
        self.assertTrue(receipt["queued"])
        self.assertFalse(receipt["ledger_verified"])

    def test_capture_timeout_is_unknown(self):
        result = self.publish(capture=lambda *_: {"returncode": 1, "timed_out": True})
        self.assertEqual(result["status"], "capture_outcome_unknown")
        self.assertTrue(result["outcome_unknown"])
        self.assertFalse(result["ledger_verified"])

    def test_invalid_capture_receipt_is_unknown(self):
        result = self.publish(capture=lambda *_: {
            "returncode": 0, "stdout": '{"queued":true,"ledger_verified":true}',
        })
        self.assertTrue(result["outcome_unknown"])
        self.assertFalse(result["ledger_verified"])

    def test_missing_runtime_and_invalid_shape_do_not_execute(self):
        self.configuration["available"] = False
        result = self.publish()
        self.assertEqual(result["status"], "chronik_runtime_unavailable")
        self.record["unrecognized"] = "value"
        self.assertEqual(self.publish()["status"], "invalid_record_shape")
        self.assertEqual(self.capture_calls, 0)

    def test_subject_shape_rejected_without_capture_or_ledger_read(self):
        for subject in ({"pr": 42}, {"commit": "abc"}, {"pr_number": "42"},
                        {"pr_number": True}, {"pr_number": 0}, {"repo": 7}, {}):
            with self.subTest(subject=subject):
                self.record["subject"] = subject
                result = self.publish(read=lambda *_: self.fail("unexpected ledger read"))
                self.assertEqual(result["status"], "invalid_subject")
                self.assertFalse(result["outcome_unknown"])
                self.assertEqual(self.capture_calls, 0)

    def test_capture_diagnostic_requires_a_complete_prewrite_refusal(self):
        diagnostic = dict(kind="chronik.capture.rejected.v1", phase="before_write",
                          code="statement_length", field="statement", limit=900)

        def publish(error, **changes):
            execution = dict(returncode=2, stdout="", stderr=json.dumps(error) + "\n")
            return self.publish(capture=lambda *_: {**execution, **changes})

        self.assertEqual(publish(diagnostic)["validation_error"], "statement_length")
        self.assertEqual(publish(dict(diagnostic, code="record_key", field="record_key",
                                      limit=None))["validation_error"], "record_key")
        for changed in (dict(phase="unknown"), dict(kind="unknown"), dict(code="unknown"),
                        dict(field="record_key"), dict(limit=True), dict(limit=None), dict(limit=901),
                        dict(extra="private")):
            result = publish({**diagnostic, **changed})
            self.assertTrue(result["outcome_unknown"])
            self.assertNotIn("private", json.dumps(result))
        duplicate = '{"phase":"unknown",' + json.dumps(diagnostic)[1:] + "\n"
        for change in (dict(timed_out=True), dict(stderr_truncated=True), dict(stderr=duplicate),
                       dict(stdout="partial"), dict(returncode=1)):
            self.assertTrue(publish(diagnostic, **change)["outcome_unknown"])

    def test_exact_canonical_validation_error_is_not_uncertainty(self):
        for diagnostic in ("invalid subject reference", "invalid evidence reference",
                           "subject.repo contains forbidden raw or credential-like data"):
            with self.subTest(diagnostic=diagnostic):
                result = self.publish(capture=lambda *_: {
                    "returncode": 2, "stdout": "",
                    "stderr": "chronik-knowledge: ValueError: " + diagnostic + "\n",
                })
                self.assertEqual(result["status"], "invalid_record")
                self.assertFalse(result["outcome_unknown"])
                self.assertFalse(result["queued"])
                self.assertNotIn(diagnostic, json.dumps(result))

    def test_exact_reference_text_rejections_preserve_redaction(self):
        for label, category in (
            ("evidence_ref", "evidence_reference"),
            ("record_key", "record_key"),
            ("ts", "timestamp"),
        ):
            for suffix in (
                "must be a nonempty bounded string",
                "contains a NUL character",
                "contains forbidden raw or credential-like data",
            ):
                diagnostic = f"{label} {suffix}"
                with self.subTest(diagnostic=diagnostic):
                    result = self.publish(capture=lambda *_: {
                        "returncode": 2, "stdout": "",
                        "stderr": "chronik-knowledge: ValueError: " + diagnostic + "\n",
                    })
                    self.assertEqual(result["status"], "invalid_record")
                    self.assertEqual(result["validation_error"], category)
                    self.assertFalse(result["outcome_unknown"])
                    self.assertFalse(result["queued"])
                    self.assertNotIn(diagnostic, json.dumps(result))

    def reject(self, diagnostic, **fields):
        return self.publish(capture=lambda *_: {
            "returncode": 2, "stdout": "",
            "stderr": "chronik-knowledge: ValueError: " + diagnostic + "\n", **fields,
        })

    def test_actionable_rejections_name_the_way_out(self):
        form = ("evidence_ref needs the form system:reference with only letters, digits and "
                ":/._@#-; without a link use conversation:<date>:<topic>")
        cases = [
            ("statement has 901 characters, limit is 900; capture a summary and "
             "reference the full text", "statement_length", "summary"),
            (form, "evidence_reference_form", "conversation:"),
        ] + [
            (f"epistemic_status {status} needs evidence beyond user-decision: and "
             "conversation: references", "evidence_beyond_origin", "technical source")
            for status in ("confirmed", "implemented", "production_verified")
        ]
        for diagnostic, category, way_out in cases:
            with self.subTest(diagnostic=diagnostic):
                result = self.reject(diagnostic)
                self.assertEqual(result["status"], "invalid_record")
                self.assertEqual(result["validation_error"], category)
                self.assertIn(way_out, result["validation_hint"])
                self.assertFalse(result["outcome_unknown"])
                self.assertFalse(result["queued"])
                self.assertNotIn(self.record["statement"], json.dumps(result))

    def test_reference_length_rejections_are_not_uncertainty(self):
        for label, category in (
            ("record_key", "record_key_length"),
            ("ts", "timestamp_length"),
            ("evidence_ref", "evidence_reference_length"),
            ("subject.repo", "subject_reference_length"),
        ):
            with self.subTest(label=label):
                result = self.reject(f"{label} has 241 characters, limit is 240")
                self.assertEqual(result["status"], "invalid_record")
                self.assertEqual(result["validation_error"], category)
                self.assertNotIn("validation_hint", result)

    def test_near_miss_of_new_rejections_remains_unknown(self):
        length = "statement has 901 characters, limit is 900"
        suffix = "; capture a summary and reference the full text"
        for diagnostic in (
            length, length + suffix + " (partial)", "outbox: " + length + suffix,
            "statement has 0901 characters, limit is 900" + suffix,
            "statement has 901 characters, limit is 900\n" + suffix,
            "record_key has 161 characters, limit is 160" + suffix,
            "source.system has 101 characters, limit is 100",
            "epistemic_status observed needs evidence beyond user-decision: and "
            "conversation: references",
        ):
            with self.subTest(diagnostic=diagnostic):
                self.assertTrue(self.reject(diagnostic)["outcome_unknown"])
        self.assertTrue(self.reject(length + suffix, timed_out=True)["outcome_unknown"])
        self.assertTrue(self.reject(length + suffix, stdout="partial")["outcome_unknown"])

    def test_unrecognized_or_truncated_capture_failure_remains_unknown(self):
        for failure in (
            {"returncode": 2, "stderr": "chronik-knowledge: ValueError: record_key contains a NUL character (partial)\n"},
            {"returncode": 2, "stderr": "chronik-knowledge: ValueError: ts contains a NUL character\n",
             "stdout": "partial"},
            {"returncode": 2, "stderr": "chronik-knowledge: ValueError: evidence_ref contains a NUL character (partial)\n"},
            {"returncode": 2, "stderr": "chronik-knowledge: ValueError: unexpected storage failure\n"},
            {"returncode": 2, "stderr": "chronik-knowledge: ValueError: invalid evidence reference\n",
             "stderr_truncated": True},
            {"returncode": 2, "stderr": "chronik-knowledge: ValueError: invalid evidence reference\n",
             "timed_out": True},
        ):
            result = self.publish(capture=lambda *_: failure)
            self.assertTrue(result["outcome_unknown"])

    def test_native_readback_distinguishes_absent_verified_conflict(self):
        original = self.publish()
        event_id = original["event_id"]
        digest = original["record_sha256"]

        def observe():
            return chronik.knowledge_publication_readback(
                event_id, digest, configuration=self.configuration, read_executor=self.read,
            )

        self.assertEqual(observe()["status"], "absent")
        self.committed = self.event
        self.assertEqual(observe()["status"], "verified")
        self.committed = {**self.event, "statement": "Different payload."}
        self.assertEqual(observe()["status"], "conflict")

    def test_invalid_content_is_not_claimed_as_queued(self):
        self.record["statement"] = ""
        result = self.publish(capture=lambda *_: {
            "returncode": 2, "stderr": "chronik-knowledge: ValueError: invalid statement\n",
        })
        self.assertFalse(result["queued"])
        self.assertFalse(result["ledger_verified"])
        self.assertNotIn("invalid statement", json.dumps(result))


class ConvergenceKnowledgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.outbox = Path(self.temp.name) / "outbox"
        self.outbox.mkdir(mode=0o700)

    @staticmethod
    def result(output, status="passed", grip="convergence-assess"):
        receipt = {
            "grip": {"name": grip}, "status": status,
            "ended_at": "2026-12-13T07:51:00Z",
            "output_sha256": chronik._sha256_bytes(chronik._canonical_bytes(output)),
        }
        digest = chronik._sha256_bytes(chronik._canonical_bytes(receipt))
        receipt["receipt_sha256"] = digest
        return {"receipt": receipt, "receipt_sha256": digest,
                "status": status, "output": output}

    @classmethod
    def assessment(cls, status="terminally_closed"):
        allowed = status == "terminally_closed"
        return cls.result({
            "kind": "grabowski.convergence_assessment",
            "request_path": "/private/not-for-ledger.json",
            "request_sha256": "a" * 64, "protocol_head": "b" * 40,
            "assessment": {"status": status, "profile_sha256": "c" * 64,
                           "assessment_id": "private-user-claim"},
            "closure_allowed": allowed,
            "decision": "allow_closure" if allowed else "block_closure",
        }, "passed" if allowed else "blocked")

    def capture(self, result, **kwargs):
        return chronik.capture_convergence_knowledge(
            result, outbox_root=self.outbox, host="heim-pc", **kwargs,
        )

    def read_event(self, receipt):
        return json.loads((self.outbox / "knowledge" /
                           (receipt["event_id"][7:] + ".json")).read_text())

    def test_positive_and_negative_evaluations_are_distinct_observations(self):
        first = self.capture(self.assessment())
        second = self.capture(self.assessment("conflicting_evidence"))
        self.assertNotEqual(first["event_id"], second["event_id"])
        self.assertFalse(first["ledger_verified"])
        self.assertTrue(first["new"])
        positive = self.read_event(first)
        negative = self.read_event(second)
        self.assertIn("terminally_closed", positive["statement"])
        self.assertIn("conflicting_evidence", negative["statement"])
        self.assertEqual("observed", positive["epistemic_status"])
        self.assertEqual("convergence-assess", positive["source"]["component"])
        self.assertEqual({"host": "heim-pc", "component": "convergence-assess"},
                         positive["subject"])
        self.assertNotIn("/private/", json.dumps(positive))
        self.assertNotIn("private-user-claim", json.dumps(positive))

    def test_exact_replay_is_idempotent(self):
        result = self.assessment()
        first = self.capture(result)
        second = self.capture(result)
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(first["outbox_sha256"], second["outbox_sha256"])
        self.assertFalse(second["new"])
        self.assertEqual(1, len(list((self.outbox / "knowledge").glob("*.json"))))

    def test_tampered_output_or_receipt_never_captured(self):
        result = self.assessment()
        result["output"]["assessment"]["status"] = "blocked"
        with self.assertRaisesRegex(ValueError, "receipt binding"):
            self.capture(result)
        result = self.assessment()
        result["receipt"]["ended_at"] = "2026-12-14T07:51:00Z"
        with self.assertRaisesRegex(ValueError, "receipt binding"):
            self.capture(result)
        self.assertFalse((self.outbox / "knowledge").exists())

    def test_preflight_failure_is_not_an_assessment(self):
        receipt = self.capture(self.result({"error": "private-path"}, "blocked"))
        self.assertEqual("not_required", receipt["classification"])
        self.assertFalse((self.outbox / "knowledge").exists())

    def test_gate_capture_distinguishes_actual_close_from_assessment(self):
        result = self.result({"convergence_gate_outcome": "pass"},
                             grip="operator-obligation-close")
        gate = {"operation": "operator-obligation-convergence-gate-result",
                "requested_outcome": "completed", "convergence_gate_outcome": "pass",
                "grip_receipt_sha256": result["receipt_sha256"],
                "convergence_receipt_sha256": "e" * 64,
                "close_file_sha256": "f" * 64}
        captured = self.capture(result, gate_record=gate, gate_audit_sha256="d" * 64)
        event = self.read_event(captured)
        self.assertEqual("operator-obligation-convergence-gate-result",
                         event["source"]["component"])
        self.assertIn("audited close decision, not a standalone assessment",
                      event["statement"])
        self.assertIn("grabowski-audit:" + "d" * 64, event["evidence_refs"])
        self.assertIn("sha256:" + "e" * 64, event["evidence_refs"])
        with self.assertRaisesRegex(ValueError, "audit identity"):
            self.capture(result, gate_record={**gate, "grip_receipt_sha256": "0" * 64},
                         gate_audit_sha256="d" * 64)


class InstalledChronikIntegrationTests(unittest.TestCase):
    def test_isolated_real_capture_import_get(self):
        # The repository's full suite uses a disposable HOME and skips this
        # optional installation proof. It never writes the real outbox/ledger.
        installation = Path.home() / ".local" / "lib" / "chronik"
        repo = installation / "current"
        runtime = installation / "runtime-python" / "bin" / "python3"
        if not (repo / "tools" / "knowledge_ledger.py").is_file() or not runtime.is_file():
            self.skipTest("installed Chronik runtime unavailable")
        repo = repo.resolve(strict=True)

        def execute(argv, cwd):
            result = subprocess.run(
                argv, cwd=cwd, capture_output=True, text=True, timeout=20,
                check=False,
            )
            return {"returncode": result.returncode, "stdout": result.stdout,
                    "stderr": result.stderr}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / "data"
            data.mkdir()
            outbox = root / "outbox"
            configuration = {
                "available": True, "repository": str(repo),
                "python": str(runtime), "data_dir": str(data),
            }
            record = {
                "record_key": "test:isolated-cli",
                "ts": "2026-11-29T10:00:00Z",
                "subject": {"repo": "heimgewebe/grabowski"},
                "knowledge_type": "observation",
                "epistemic_status": "observed",
                "statement": "Isolated canonical CLI integration test.",
                "evidence_refs": ["test:canonical-cli"],
                "relations": [],
            }

            def publish(value):
                return chronik.publish_knowledge(
                    value, configuration=configuration, outbox_root=outbox,
                    capture_executor=execute, read_executor=execute,
                )

            rejected = publish({**record, "evidence_refs": ["test:bad\x00ref"]})
            self.assertEqual(rejected["status"], "invalid_record", rejected)
            self.assertEqual(rejected["validation_error"], "evidence_reference")
            self.assertFalse(rejected["outcome_unknown"])
            self.assertFalse(list(outbox.rglob("*.json")))

            rejected_key = publish({**record, "record_key": "test:" + "sk-" + "x" * 24})
            self.assertEqual(rejected_key["status"], "invalid_record", rejected_key)
            self.assertEqual(rejected_key["validation_error"], "record_key")
            self.assertFalse(rejected_key["outcome_unknown"])
            self.assertFalse(rejected_key["queued"])
            self.assertFalse(list(outbox.rglob("*.json")))

            captured = publish(record)
            self.assertTrue(captured["queued"], captured)
            self.assertFalse(captured["ledger_verified"])
            imported = execute([
                str(runtime), "-I", str(repo / "tools" / "knowledge_ledger.py"),
                "--data-dir", str(data), "--outbox-root", str(outbox),
                "import-pending", "--limit", "1",
            ], repo)
            self.assertEqual(imported["returncode"], 0, imported["stderr"])
            verified = publish(record)
            self.assertEqual(verified["status"], "ledger_verified", verified)
            self.assertEqual(verified["event_id"], captured["event_id"])
            self.assertEqual(verified["record_sha256"], captured["record_sha256"])
            conflict = publish({**record, "statement": "Different payload."})
            self.assertEqual(conflict["status"], "identity_conflict")
            self.assertEqual(len(list((outbox / "knowledge").glob("*.json"))), 1)

            # Exercise the actual native producer, import and existing global
            # component/host selectors, without touching the production ledger.
            recorded = [
                chronik.capture_convergence_knowledge(
                    ConvergenceKnowledgeTests.assessment(status),
                    outbox_root=outbox, host=host,
                )
                for status, host in (
                    ("terminally_closed", "heim-pc"),
                    ("conflicting_evidence", "commonserver"),
                )
            ]
            self.assertTrue(all(not item["ledger_verified"] for item in recorded))
            imported = execute([
                str(runtime), "-I", str(repo / "tools" / "knowledge_ledger.py"),
                "--data-dir", str(data), "--outbox-root", str(outbox),
                "import-pending",
            ], repo)
            self.assertEqual(imported["returncode"], 0, imported["stderr"])

            def convergence_search(*extra):
                response = execute([
                    str(runtime), "-I", str(repo / "tools" / "knowledge_ledger.py"),
                    "--data-dir", str(data), "search",
                    "--component", "convergence-assess",
                    "--knowledge-type", "operation", *extra,
                ], repo)
                self.assertEqual(response["returncode"], 0, response["stderr"])
                return json.loads(response["stdout"])

            global_result = convergence_search()
            self.assertEqual(2, global_result["matching_count"])
            self.assertEqual({item["event_id"] for item in recorded},
                             {item["event"]["event_id"] for item in global_result["events"]})
            self.assertTrue(global_result["ledger_snapshot"]["integrity_valid"])
            local_result = convergence_search("--host", "heim-pc")
            self.assertEqual(1, local_result["matching_count"])
            self.assertEqual(recorded[0]["event_id"],
                             local_result["events"][0]["event"]["event_id"])
            self.assertEqual(0, convergence_search("--host", "no-host")["matching_count"])


def real_schema_dependencies_available():
    for name in ("mcp", "pydantic"):
        try:
            if importlib.util.find_spec(name) is None:
                return False
        except (ImportError, ValueError):
            return False
    return True


@unittest.skipUnless(real_schema_dependencies_available(), "real MCP dependencies unavailable")
class PublicationSchemaTests(unittest.TestCase):
    def test_registered_tool_exposes_bounded_semantic_input(self):
        import grabowski_tasks as tasks
        if not callable(getattr(tasks.mcp, "list_tools", None)):
            self.skipTest("shared-process MCP test double; run schema test in isolation")
        tool = next(item for item in asyncio.run(tasks.mcp.list_tools())
                    if item.name == "grabowski_chronik_knowledge_publish")
        properties = tool.inputSchema["properties"]
        self.assertEqual(properties["record_key"]["maxLength"], 160)
        self.assertEqual(properties["statement"]["maxLength"], 900)
        self.assertEqual(properties["evidence_refs"]["maxItems"], 8)
        self.assertIn("ledger_verified", tool.description)
        subject = properties["subject"]
        if "$ref" in subject:
            subject = tool.inputSchema["$defs"][subject["$ref"].split("/")[-1]]
        self.assertEqual(set(subject["properties"]),
                         {"repo", "host", "service", "component", "pr_number", "task_id"})
        self.assertEqual(subject["properties"]["pr_number"]["type"], "integer")
        self.assertFalse(subject["additionalProperties"])
        self.assertNotIn("path", properties)
        self.assertNotIn("argv", properties)

    def test_transport_subject_strict_types(self):
        from pydantic import TypeAdapter, ValidationError
        adapter = TypeAdapter(chronik.ChronikKnowledgeSubject)
        self.assertEqual(adapter.validate_python({"pr_number": 42}), {"pr_number": 42})
        for subject in ({"pr": 42}, {"commit": "x"}, {"pr_number": "42"},
                        {"pr_number": True}, {"repo": 42}):
            with self.subTest(subject=subject), self.assertRaises(ValidationError):
                adapter.validate_python(subject)

    def test_publication_audit_does_not_overwrite_native_payload_digest(self):
        import grabowski_tasks as tasks
        receipt = {"kind": "grabowski_chronik_knowledge_publication", "schema_version": 1,
                   "event_id": "sha256:" + "a" * 64, "record_sha256": "b" * 64,
                   "status": "capture_outcome_unknown", "queued": False,
                   "ledger_verified": False, "outcome_unknown": True, "historical_only": True}
        with (
            mock.patch.object(tasks.operator, "_require_operator_mutation"),
            mock.patch.object(tasks.chronik, "publish_knowledge", return_value=receipt),
            mock.patch.object(tasks.base, "_append_audit") as append,
        ):
            emitted = tasks.grabowski_chronik_knowledge_publish(
                record_key="test:uncertain", ts="2026-11-29T10:00:00Z",
                subject={"repo": "heimgewebe/grabowski"}, knowledge_type="observation",
                epistemic_status="observed", statement="A bounded test record.",
                evidence_refs=["test:publication"],
            )
        audit = append.call_args.args[0]
        self.assertNotIn("record_sha256", audit)
        self.assertEqual(audit["knowledge_record_sha256"], emitted["record_sha256"])
        self.assertEqual(audit["receipt_sha256"], emitted["receipt_sha256"])
        self.assertEqual(chronik.knowledge_uncertainty_identity(audit),
                         (emitted["event_id"], emitted["record_sha256"]))

    def test_publication_optional_hashes_are_not_projection_schema_errors(self):
        import grabowski_audit_query as audit_query

        for payload, ledger in ((None, None), ("a" * 64, None),
                                ("a" * 64, "b" * 64)):
            with self.subTest(payload=payload, ledger=ledger):
                record = {
                    "operation": "chronik-knowledge-publication",
                    "knowledge_record_sha256": payload,
                    "knowledge_ledger_sha256": ledger,
                }
                projected, omitted = audit_query._project_record(record)
                self.assertEqual(omitted, [])
                for field, value in (
                    ("knowledge_record_sha256", payload),
                    ("knowledge_ledger_sha256", ledger),
                ):
                    if value is None:
                        self.assertNotIn(field, projected)
                    else:
                        self.assertEqual(projected[field], value)

        for value in ("invalid", 0, False):
            with self.subTest(malformed=value):
                _, omitted = audit_query._project_record({
                    "operation": "chronik-knowledge-publication",
                    "knowledge_record_sha256": value,
                })
                self.assertEqual(omitted, ["knowledge_record_sha256"])
        _, omitted = audit_query._project_record({
            "operation": "other", "knowledge_record_sha256": None,
        })
        self.assertEqual(omitted, ["knowledge_record_sha256"])

    def test_mutation_gate_precedes_publication(self):
        import grabowski_tasks as tasks
        with (
            mock.patch.object(tasks.operator, "_require_operator_mutation",
                              side_effect=PermissionError("blocked")) as gate,
            mock.patch.object(tasks.chronik, "publish_knowledge") as publish,
        ):
            with self.assertRaises(PermissionError):
                tasks.grabowski_chronik_knowledge_publish(
                    record_key="test:blocked", ts="2026-11-29T10:00:00Z",
                    subject={"repo": "heimgewebe/grabowski"},
                    knowledge_type="observation", epistemic_status="observed",
                    statement="A bounded test record.", evidence_refs=["test:gate"],
                )
            gate.assert_called_once_with("durable_job")
            publish.assert_not_called()


if __name__ == "__main__":
    unittest.main()
