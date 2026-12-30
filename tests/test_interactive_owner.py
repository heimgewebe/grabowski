"""An existing interactive owner can publish only its own validated paths."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import grabowski_bureau_pickup as p
import grabowski_mcp as editor
import grabowski_resources as rs


class InteractiveOwner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = self.home = Path(tmp.name)
        rid = self.rid = "BUR-RUN-20261230T193617Z-1111111111"
        own = self.owner = "bureau-run:" + rid
        self.repo = home / "repos" / "sample"
        self.path = home / "repos" / ".bureau-worktrees" / rid
        for path in (self.repo, self.path):
            path.mkdir(parents=True)
        self.file = self.path / "one.py"
        self.file.write_text("before")
        key = self.key = "path:" + str(self.repo / "one.py")
        for stub in (patch.object(Path, "home", return_value=home),
                     patch.object(rs, "RESOURCE_DB", home / "isolated" / "leases.sqlite3"),
                     patch.object(editor, "_resolve_write_target", side_effect=lambda path: (Path(path), Path(path).exists())),
                     patch.object(editor, "_require_mutations_enabled"),
                     patch.object(p.operator, "_require_operator_mutation")):
            stub.start()
            self.addCleanup(stub.stop)
        now = rs._now()
        with rs._database() as db:
            db.execute("INSERT INTO leases (resource_key,owner_id,purpose,acquired_at_unix,updated_at_unix,"
                       "expires_at_unix,metadata_sha256,metadata_json) VALUES (?,?,?,?,?,?,?,?)",
                       (key, own, "interactive", now-5, now-5, now+3600, "a"*64, "{}"))
            snap = rs._release_lease_snapshot(db.execute("SELECT * FROM leases").fetchone())
        run = self.run_row = dict(run_id=rid, state="assigned", error=None, worker_id="worker",
                                  attempt=2, reservations=[{"mode":"write"}], workspace_path=str(self.path),
                                  envelope_sha256="b"*64)
        self.status = dict(coordination_sha256="d"*64, journal_available=True,
                           root_binding_source="journal-bound", registry_binding_sha256="e"*64,
                           coordination_root=str(home), execution_binding=dict(
                               actively_bound=True, external_binding={"present":False}),
                           coordination=dict(run=run, status="coordinated", blocking=False,
                               claim_intent_sha256="c"*64, lease=dict(status="active-bound",
                               binding=dict(lease_snapshots=[snap]))))
        self.kw = dict(run_id=rid, worker_id="worker", attempt=2, envelope_sha256="b"*64,
                       expected_coordination_sha256="d"*64, expected_leases=[snap])
        self.change = dict(path="one.py", expected_sha256=hashlib.sha256(b"before").hexdigest(), content="after")
        from unittest.mock import MagicMock
        n = self.native = MagicMock()
        n.binding = dict(identity=dict(binding_sha256="e"*64))
        n.root = home
        n.v2._claim_bound_envelope.return_value = dict(task=dict(execution=dict(mode="interactive-agent")),
            claim_intent=dict(workspace=dict(repository=str(self.repo)), intent_sha256="c"*64,
                              required_resource_keys=[key], lease_owner_id=own))
        n.store._run_on.return_value = run
        status = patch.object(p,"grabowski_bureau_pickup_status",return_value=self.status)
        status.start()
        self.addCleanup(status.stop)

    def test_exact_owner_no_reacquisition(self):
        with patch.object(editor,"_leased_replace_text",return_value={"id":"original"}) as replace, \
                patch.object(rs,"acquire_resources",side_effect=AssertionError):
            result = p.apply_interactive_assignment(self.native,changes=[self.change],**self.kw)
            self.assertEqual(result["status"],"edited")
            replace.assert_called_once_with(self.file, True, "after", self.change["expected_sha256"])

    def test_foreign_attempt_scope_digest_or_new_lease(self):
        with patch.object(editor,"_leased_replace_text") as replace:
            for kw in (dict(worker_id="foreign"),dict(attempt=True),dict(attempt=1),
                       dict(expected_coordination_sha256="0"*64),dict(envelope_sha256="1"*64)):
                with self.assertRaises(ValueError):
                    p.apply_interactive_assignment(self.native,changes=[self.change],**dict(self.kw,**kw))
            for edit in (dict(path="../one.py"),dict(path="other.py"),dict(expected_sha256="0"*64)):
                with self.assertRaises(ValueError):
                    p.apply_interactive_assignment(self.native,changes=[dict(self.change,**edit)],**self.kw)
            self.native.store._run_on.return_value = dict(self.run_row,attempt=3)
            with self.assertRaises(ValueError):
                p.apply_interactive_assignment(self.native,changes=[self.change],**self.kw)
            with rs._database() as db:
                db.execute("UPDATE leases SET updated_at_unix=updated_at_unix+1")
            with self.assertRaisesRegex(ValueError,"generation"):
                p.apply_interactive_assignment(self.native,changes=[self.change],**self.kw)
            replace.assert_not_called()

    def test_competition_that_won_the_race_prevents_return(self):
        key = f"repo:{self.path}:operation:agent-competition:active"
        with rs._database() as db:
            db.execute("INSERT INTO leases (resource_key,owner_id,purpose,acquired_at_unix,"
                       "updated_at_unix,expires_at_unix,metadata_sha256,metadata_json) "
                       "SELECT ?, 'task:active', purpose, acquired_at_unix, updated_at_unix, "
                       "expires_at_unix, metadata_sha256, metadata_json FROM leases", (key,))
        with patch.object(p, "grabowski_bureau_pickup_release"), self.assertRaisesRegex(
            ValueError, "competition still active",
        ):
            p.apply_interactive_assignment(self.native, return_without_effects=True, **self.kw)
        self.native.v2.fail_run.assert_not_called()

    def test_return_only_follows_voluntary_cas(self):
        n = self.native
        with patch.object(p,"grabowski_bureau_pickup_release",return_value={"status":"released"}) as release:
            n.workspace.side_effect = ValueError("dirty")
            with self.assertRaises(ValueError):
                p.apply_interactive_assignment(n,return_without_effects=True,**self.kw)
            n.v2.fail_run.assert_not_called()
            n.workspace.side_effect = None
            n.v2.fail_run.side_effect = ValueError("stale")
            with self.assertRaises(ValueError):
                p.apply_interactive_assignment(n,return_without_effects=True,**self.kw)
            release.assert_not_called()
            n.v2.fail_run.side_effect = None
            self.assertEqual(p.apply_interactive_assignment(n,return_without_effects=True,**self.kw)["status"],"released")
            self.assertEqual(n.v2.fail_run.call_args.kwargs["expected_assignment"],self.run_row)
            release.assert_called_once_with(self.rid)
