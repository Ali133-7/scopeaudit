"""Authorization, stage handoff, checkpoint and export tests; loopback only."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scopeaudit import jobs, reports, workflow
from scopeaudit.scope import AuditError, load_scope


class Workflow(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        now = datetime.now(timezone.utc)
        self.cfg = {"version": 1, "authorization": {
            "reference": "LOCAL-WORKFLOW-FIXTURE",
            "from": (now - timedelta(minutes=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat()},
            "repos": [], "provider": {"name": "none"},
            "network": {"targets": [{"ip": "127.0.0.1", "ports": [49999]}],
                        "methods": ["connect"], "max_rate": 5,
                        "scan_delay_ms": 200, "host_timeout_seconds": 30, "max_retries": 0},
            "workflow": {"target": "127.0.0.1", "stages": ["service_scan"],
                         "online_research": False},
            "limits": {"job_seconds": 60, "task_seconds": 30, "retries": 0}}
        self.scope = self.root / "scope.json"
        self.db = jobs.database(self.root / "state")
        self.addCleanup(self.db.close)

    def save(self):
        self.scope.write_text(json.dumps(self.cfg))
        return load_scope(self.scope)[0]

    def fake_scan(self, db, state, scope_path, jid=None, resume=False):
        cfg, sha = load_scope(scope_path)
        report = {"version": "1.9.0", "job": jid, "authorization": "LOCAL-WORKFLOW-FIXTURE",
                  "started": jobs.now(), "finished": jobs.now(), "policy": "fixture",
                  "scope_sha256": sha, "scanners": {"nmap": "fixture"}, "files": 1,
                  "inventory": {"scanned": [{"repo": "network", "path": "127.0.0.1",
                                            "sha256": "fixture"}], "skipped": []},
                  "notes": [], "network_services": [], "findings": []}
        with db:
            db.execute("UPDATE jobs SET status='completed',report=? WHERE id=?",
                       (json.dumps(report), jid))
        return jid

    def test_exact_target_and_fixed_stages(self):
        cfg = self.save()
        planned, _ = workflow.plan(cfg, "127.0.0.1")
        self.assertEqual([x["id"] for x in planned["selected"]], ["service_scan"])
        with self.assertRaises(AuditError):
            workflow.plan(cfg, "127.0.0.2")
        self.cfg["workflow"]["stages"] = ["service_scan", "unknown_tool"]
        with self.assertRaises(AuditError):
            self.save()

    def test_offline_report_and_exports(self):
        self.save()
        with patch.object(workflow.network_inventory, "run", self.fake_scan):
            jid = workflow.run(self.db, self.root / "state", self.scope)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(report["workflow_stages"][0]["status"], "completed")
        self.assertEqual(report["workflow_stages"][0]["job"],
                         json.loads(self.db.execute("SELECT meta FROM tasks WHERE job=?", (jid,)).fetchone()[0])["child_job"])
        for fmt in ("md", "json", "sarif"):
            self.assertTrue((self.root / "state" / "reports" / jid / ("report." + fmt)).is_file())
        self.assertIn("Approved workflow", reports.render(report, "md"))

    def test_completed_child_is_reused_on_resume(self):
        self.save()
        calls = 0
        original = workflow._checkpoint

        def interrupt_once(*args):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise KeyboardInterrupt
            return original(*args)

        with patch.object(workflow.network_inventory, "run", self.fake_scan), \
             patch.object(workflow, "_checkpoint", interrupt_once):
            with self.assertRaises(AuditError):
                workflow.run(self.db, self.root / "state", self.scope)
        jid = self.db.execute("SELECT id FROM jobs WHERE scope=? ORDER BY rowid LIMIT 1",
                              (str(self.scope),)).fetchone()[0]
        self.assertEqual(jobs.job(self.db, jid)["status"], "interrupted")
        with patch.object(workflow.network_inventory, "run", side_effect=AssertionError("rerun")):
            workflow.run(self.db, self.root / "state", self.scope, jid=jid, resume=True)
        self.assertEqual(jobs.job(self.db, jid)["status"], "completed")

    def test_closed_port_blocks_separately_approved_web_stage(self):
        self.cfg["web"] = {"hosts": ["127.0.0.1"], "path_prefixes": ["/approved"],
                           "max_urls": 10}
        self.cfg["web_live"] = {"origin": "http://127.0.0.1:49999",
                                "paths": ["/approved/example"],
                                "required_headers": ["x-content-type-options"],
                                "max_requests": 2, "min_interval_ms": 500,
                                "reflect_queries": False}
        self.cfg["workflow"]["stages"].append("web_check")
        self.save()
        urls = self.root / "urls.txt"
        urls.write_text("http://127.0.0.1:49999/approved/example\n")
        with patch.object(workflow.network_inventory, "run", self.fake_scan), \
             patch.object(workflow.web_check, "run", side_effect=AssertionError("web request")):
            jid = workflow.run(self.db, self.root / "state", self.scope, urls=urls)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(report["workflow_stages"][1]["status"], "skipped")
        self.assertIn("not observed open", report["workflow_stages"][1]["reason"])

    def configure_api_auto(self):
        self.cfg["repos"] = [{"id": "fixture-api", "root": str(ROOT / "examples"),
                              "directories": ["."], "sources": ["openapi"]}]
        self.cfg["dynamic"] = {
            "base_url": "http://127.0.0.1:49999",
            "accounts": {"owner": {"role": "owner", "token_env": "SCOPEAUDIT_OWNER_TOKEN"}},
            "max_requests": 1,
            "cases": [{"id": "browser_review", "type": "manual",
                       "path": "/fixtures/manual-review", "method": "GET",
                       "category": "dom_xss", "accounts": []}]}
        self.cfg["autonomous"] = {
            "repo": "fixture-api", "openapi_file": "openapi.yaml",
            "paths": ["/fixtures/headers"], "account": "owner",
            "required_headers": ["x-content-type-options"],
            "max_requests": 1, "min_interval_ms": 200,
            "include_approved_cases": True}
        self.cfg["workflow"]["stages"] = ["service_scan", "api_auto"]

    def test_auto_api_plan_is_exact_and_nonduplicating(self):
        self.configure_api_auto()
        cfg = self.save()
        planned, _ = workflow.plan(cfg)
        self.assertEqual([stage["id"] for stage in planned["selected"]],
                         ["service_scan", "api_auto"])
        self.assertEqual(planned["selected"][1]["request_cost"], 1)
        self.assertEqual(planned["http_request_ceiling"], 1)
        self.assertEqual(len(planned["selected"][1]["selected_checks"]), 2)
        self.cfg["workflow"]["stages"].append("api_test")
        with self.assertRaises(AuditError):
            self.save()
        self.cfg["workflow"]["stages"].remove("api_test")
        self.cfg["dynamic"]["base_url"] = "http://127.0.0.2:49999"
        with self.assertRaises(AuditError):
            self.save()

    def test_closed_port_blocks_auto_api_requests(self):
        self.configure_api_auto()
        self.save()
        with patch.object(workflow.network_inventory, "run", self.fake_scan), \
             patch.object(workflow.autonomous, "run", side_effect=AssertionError("API request")):
            jid = workflow.run(self.db, self.root / "state", self.scope)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(report["workflow_stages"][1]["status"], "skipped")
        self.assertIn("not observed open", report["workflow_stages"][1]["reason"])

    def test_route_link_accepts_stored_fixture_write_path(self):
        self.cfg["dynamic"] = {"base_url": "http://127.0.0.1:49999",
                               "cases": [{"id": "stored_note", "write_path": "/fixtures/notes"}]}
        findings = [{"repo": "dynamic", "path": "api/stored_note",
                     "finding_id": "api-note", "evidence": [{"id": "api-evidence"}]},
                    {"repo": "web-live", "path": "127.0.0.1/fixtures/notes",
                     "finding_id": "web-note", "evidence": [{"id": "web-evidence"}]}]
        links = workflow._links(self.cfg, findings)
        self.assertEqual(len(links), 1)
        self.assertEqual(set(links[0]["finding_ids"]), {"api-note", "web-note"})

    def test_public_research_requires_explicit_opt_in(self):
        self.cfg["workflow"]["stages"].append("service_research")
        with self.assertRaises(AuditError):
            self.save()
        self.cfg["workflow"]["online_research"] = True
        self.save()

    def test_research_receives_completed_inventory_job(self):
        self.cfg["workflow"]["stages"].append("service_research")
        self.cfg["workflow"]["online_research"] = True
        self.save()
        source_jobs = []

        def fake_research(db, state, source_job, online=False):
            self.assertTrue(online)
            source_jobs.append(source_job)
            source = jobs.report_for(db, source_job)
            child = jobs.create(db, self.scope)
            with db:
                db.execute("UPDATE jobs SET status='completed',report=? WHERE id=?",
                           (json.dumps({**source, "job": child, "findings": []}), child))
            return child

        with patch.object(workflow.network_inventory, "run", self.fake_scan), \
             patch.object(workflow.service_advisories, "run", fake_research):
            jid = workflow.run(self.db, self.root / "state", self.scope)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(source_jobs, [report["workflow_stages"][0]["job"]])

    def test_changed_input_blocks_resume(self):
        self.cfg["web"] = {"hosts": ["127.0.0.1"], "path_prefixes": ["/approved"],
                           "max_urls": 10}
        self.cfg["web_live"] = {"origin": "http://127.0.0.1:49999",
                                "paths": ["/approved/example"],
                                "required_headers": ["x-content-type-options"],
                                "max_requests": 2, "min_interval_ms": 500,
                                "reflect_queries": False}
        self.cfg["workflow"]["stages"] = ["web_check"]
        self.save()
        urls = self.root / "urls.txt"
        urls.write_text("http://127.0.0.1:49999/approved/example\n")
        with patch.object(workflow.web_check, "run", side_effect=jobs.Paused("fixture pause")):
            with self.assertRaises(jobs.Paused):
                workflow.run(self.db, self.root / "state", self.scope, urls=urls)
        jid = self.db.execute("SELECT job FROM job_versions WHERE engine=?", (workflow.ENGINE,)).fetchone()[0]
        urls.write_text("http://127.0.0.1:49999/approved/example?q=changed\n")
        with self.assertRaises(AuditError):
            workflow.run(self.db, self.root / "state", self.scope, jid=jid, resume=True)

    def test_expired_grant_fails_before_plan(self):
        self.cfg["authorization"]["until"] = "2020-01-01T00:00:00+00:00"
        with self.assertRaises(AuditError):
            self.save()

    def test_paused_static_child_cannot_be_reported_complete(self):
        sample = self.root / "sample"
        sample.mkdir()
        (sample / "app.py").write_text("pass\n")
        self.cfg["repos"] = [{"id": "sample", "root": "sample", "directories": ["."],
                              "sources": ["source"]}]
        self.cfg["workflow"]["stages"] = ["static"]
        self.save()

        def pause_child(db, state, child, resume=False):
            with db:
                db.execute("UPDATE jobs SET status='paused' WHERE id=?", (child,))

        with patch.object(workflow.jobs, "run", pause_child):
            with self.assertRaises(jobs.Paused):
                workflow.run(self.db, self.root / "state", self.scope)
        parent = self.db.execute("SELECT job FROM job_versions WHERE engine=?", (workflow.ENGINE,)).fetchone()[0]
        self.assertEqual(jobs.job(self.db, parent)["status"], "paused")
        self.assertIsNone(self.db.execute("SELECT result FROM tasks WHERE job=?", (parent,)).fetchone()[0])


if __name__ == "__main__":
    unittest.main()
