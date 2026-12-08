import json
import subprocess
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from scopeaudit import hunter, jobs, verify
from scopeaudit.scope import AuditError


class HunterReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.scope = self.root / "scope.json"
        self.scope.write_text("{}")
        self.signature = hunter.scope_hash(self.scope)
        self.db = jobs.database(self.root / "state")
        self.addCleanup(self.db.close)
        self.count = 0

    def add(self, findings, checks=(), policy="coverage-a", signature=None, **fields):
        self.count += 1
        signature = signature or self.signature
        jid = f"{self.count:016x}"
        report = {"job": jid, "scope_sha256": signature, "policy": policy, "version": "test",
                  "started": f"2026-01-01T00:{self.count:02}:00+00:00",
                  "finished": f"2026-01-01T00:{self.count:02}:10+00:00",
                  "findings": findings, "checks": list(checks), **fields}
        with self.db:
            self.db.execute("INSERT INTO jobs(id,scope,hash,created,status,report) VALUES(?,?,?,?,'completed',?)",
                            (jid, str(self.scope), signature, report["started"], json.dumps(report)))
        return jid

    def finding(self, **fields):
        return {"finding_id": "finding-a", "fingerprint": "finding-a", "match_confidence": "structural",
                "repo": "sample", "path": "service.py", "rule": "CONFIG", "severity": "high",
                "confidence": "medium", "reason": "Configuration needs review.", "fix": "Review the configuration.",
                "evidence": [{"id": "ev-a", "tool": "fixture", "raw": "PRIVATE_BODY"}], **fields}

    def queue(self):
        return hunter.collect(self.db, self.signature)["cases"]

    def test_deduplicates_but_keeps_scopes_policies_and_ambiguous_locations_separate(self):
        self.add([self.finding()])
        self.add([self.finding()], workflow_stages=[])
        self.add([self.finding()], signature="other")
        self.add([self.finding()])
        self.add([self.finding(match_confidence="ambiguous")], policy="b")
        self.add([self.finding(match_confidence="ambiguous")], policy="b")
        review = hunter.collect(self.db, self.signature)
        self.assertEqual((review["completed_reports"], review["workflow_summaries"]), (4, 1))
        self.assertEqual(sorted(c["observed_runs"] for c in review["cases"]), [1, 1, 2])
        self.assertEqual(review["counts"], {"recurring": 1, "new": 1, "needs_retest": 1})

    def test_absence_exact_retest_and_return(self):
        check = {"id": "headers", "type": "web_baseline", "status": "failed", "evidence_id": "ev-a"}
        before = self.add([self.finding()], [check])
        self.add([], [{**check, "status": "passed", "type": "unrelated"}])
        self.assertEqual(self.queue()[0]["status"], "needs_retest")
        self.add([], [{**check, "status": "passed", "evidence_id": None}])
        self.assertIsNone(self.queue()[0]["retest"])
        latest = self.add([], [{**check, "status": "passed", "evidence_id": "ev-pass"}])
        self.assertEqual(self.queue()[0]["retest"], {"job": latest, "evidence_ids": ["ev-pass"]})
        self.add([self.finding()], [check])
        case = self.queue()[0]
        self.assertEqual((case["status"], case["first_job"], case["observed_runs"]), ("returned", before, 2))

    def test_overlapping_or_nonmatching_verification_cannot_close_case(self):
        before = self.add([self.finding()])
        after = self.add([], started="2026-01-01T00:01:00+00:00")
        with self.db:
            self.db.execute("INSERT INTO verified_findings VALUES(?,?,?,'passed','vr-a')", (before, after, "finding-a"))
        self.assertEqual(self.queue()[0]["status"], "needs_retest")
        after = self.add([])
        with self.db:
            self.db.execute("INSERT INTO verified_findings VALUES(?,?,?,'passed','vr-b')", (before, after, "another"))
        self.assertIsNone(self.queue()[0]["retest"])
        with self.db:
            self.db.execute("INSERT INTO verified_findings VALUES(?,?,?,'passed','vr-c')", (before, after, "finding-a"))
        self.assertEqual(self.queue()[0]["retest"]["evidence_ids"], ["vr-c"])

    def test_static_verifier_records_actual_ci_retest(self):
        repo = self.root / "project"
        name = ".github/workflows/build.yml"
        workflow = repo / name
        workflow.parent.mkdir(parents=True)
        weak = "permissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps: []\n"
        workflow.write_text(weak)
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "add", name], check=True)
        now = datetime.now(timezone.utc)
        self.scope.write_text(json.dumps({"version": 1, "authorization": {"reference": "LOCAL-CI-TEST",
            "from": (now - timedelta(minutes=1)).isoformat(), "until": (now + timedelta(hours=1)).isoformat()},
            "repos": [{"id": "demo", "root": str(repo), "directories": [".github/workflows"],
                       "sources": ["ci"], "ci_permissions": {name: {"build": {"contents": "read"}}}}],
            "provider": {"name": "none"}, "scanners": []}))
        self.signature = hunter.scope_hash(self.scope)
        state = self.root / "state"
        before = jobs.create(self.db, self.scope)
        jobs.run(self.db, state, before)
        time.sleep(1.05)
        workflow.write_text(weak.replace("write-all", "{contents: read}"))
        after = jobs.create(self.db, self.scope)
        jobs.run(self.db, state, after)
        self.assertEqual(self.queue()[0]["status"], "needs_retest")
        result = verify.run(self.db, state, before, after, self.root / "verification")
        case = self.queue()[0]
        self.assertEqual(case["status"], "check_passed")
        self.assertEqual(case["retest"]["evidence_ids"], [result["findings"][0]["verification"]["evidence_id"]])

    def test_legacy_import_splits_origin_and_parameter(self):
        evs = [{"id": f"ev-{i}", "tool": "sqlmap", "rule_id": "reported-injection-get",
                "facts": {"origin": origin, "parameter": param, "raw": "PRIVATE_BODY"}}
               for i, (origin, param) in enumerate([("https://example.test:443", "id"),
                    ("https://example.test:443", "item"), ("http://example.test:80", "id")])]
        self.add([self.finding(repo="web", evidence=evs)])
        self.assertEqual(len(self.queue()), 3)
        self.assertNotIn("PRIVATE_BODY", json.dumps(self.queue()))

    def test_snapshots_and_local_disposition_survive_refresh(self):
        self.add([self.finding(path="sample?token=PRIVATE_QUERY", reason="Bearer PRIVATE_TOKEN")])
        out = self.root / "output"
        old = hunter.publish(self.db, self.signature, out)
        self.assertEqual(old, hunter.publish(self.db, self.signature, out))
        case = self.queue()[0]
        hunter.mark(self.db, self.scope, case["id"], "reported", "BUG-12")
        hunter.mark(self.db, self.scope, case["id"], "reviewed")
        updated = hunter.publish(self.db, self.signature, out)
        self.assertNotEqual(old, updated)
        for folder in (old, updated):
            for f in folder.rglob("*"):
                if f.is_file():
                    self.assertNotIn("PRIVATE_", f.read_text())
        self.assertIn("BUG-12", (updated / "cases" / (case["id"] + ".md")).read_text())
        self.assertNotIn("BUG-12", (old / "review.json").read_text())
        self.assertIn(updated.name, (updated.parent / "index.md").read_text())
        with self.assertRaises(AuditError):
            hunter.mark(self.db, self.scope, "a" * 64, "reported")
        with self.assertRaises(AuditError):
            hunter.mark(self.db, self.scope, case["id"], "reported", "https://example.test")

    def test_watch_refreshes_on_external_commit_and_reuses_unchanged_snapshot(self):
        self.add([self.finding()])
        other = jobs.database(self.root / "state")
        self.addCleanup(other.close)
        out = self.root / "watched"
        cid = self.queue()[0]["id"]
        ticks = []
        def wait(_):
            ticks.append(1)
            if len(ticks) == 2:
                hunter.mark(other, self.scope, cid, "reported", "BUG-7")
            if len(ticks) == 3:
                raise KeyboardInterrupt
        with patch("scopeaudit.hunter.time.sleep", side_effect=wait), patch("builtins.print") as messages:
            with self.assertRaises(KeyboardInterrupt):
                hunter.run(self.db, self.scope, out, watch=True)
        self.assertEqual(messages.call_count, 2)
        snapshot = Path(messages.call_args.args[0]).parent
        self.assertEqual(json.loads((snapshot / "review.json").read_text())["cases"][0]["reference"], "BUG-7")
