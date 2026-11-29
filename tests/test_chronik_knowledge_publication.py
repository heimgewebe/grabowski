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

    def test_invalid_content_is_not_claimed_as_queued(self):
        self.record["statement"] = ""
        result = self.publish(capture=lambda *_: {
            "returncode": 2, "stderr": "chronik-knowledge: ValueError: invalid statement\n",
        })
        self.assertFalse(result["queued"])
        self.assertFalse(result["ledger_verified"])
        self.assertNotIn("invalid statement", json.dumps(result))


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
        self.assertNotIn("path", properties)
        self.assertNotIn("argv", properties)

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
