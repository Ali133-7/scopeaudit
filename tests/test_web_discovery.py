"""Bounded link intake and handoff tests against a disposable loopback server."""
import json
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scopeaudit import jobs, reports, web_crawl, web_discovery, workflow
from scopeaudit.scope import AuditError, load_scope


class Fixture(BaseHTTPRequestHandler):
    requests = []
    fixed = False
    blocked = False

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.requests.append(self.path)
        path = urlsplit(self.path).path
        if self.blocked:
            status, body = 429, "limit"
        elif path == "/demo/start":
            status, body = 200, (
                '<a href="/demo/reflect?q=private-example&token=never-send">reflect</a>'
                '<a href="/demo/needs">candidate</a>'
                '<a href="https://outside.example/demo/reflect">outside</a>'
                '<a href="/outside">prefix</a>')
        elif path == "/demo/reflect":
            status = 200
            value = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            body = escape(value) if self.fixed else value
        else:
            status, body = 404, "missing"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        if self.fixed:
            self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)


class Discovery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        Fixture.requests = []
        Fixture.fixed = Fixture.blocked = False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        now = datetime.now(timezone.utc)
        origin = "http://127.0.0.1:" + str(self.server.server_port)
        self.cfg = {"version": 1, "authorization": {
            "reference": "LOCAL-DISCOVERY-FIXTURE",
            "from": (now - timedelta(minutes=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat()},
            "repos": [], "provider": {"name": "none"},
            "web": {"hosts": ["127.0.0.1"], "path_prefixes": ["/demo"],
                    "max_urls": 10},
            "web_live": {"origin": origin, "paths": ["/demo/start", "/demo/reflect"],
                         "required_headers": ["x-content-type-options"],
                         "max_requests": 4, "min_interval_ms": 500,
                         "reflect_queries": True},
            "discovery": {"seed_paths": ["/demo/start"], "max_requests": 1,
                          "max_links": 10, "min_interval_ms": 500},
            "workflow": {"target": "127.0.0.1",
                         "stages": ["web_discover", "web_check"],
                         "online_research": False},
            "limits": {"job_seconds": 45, "task_seconds": 20, "retries": 0}}
        self.scope = self.root / "scope.json"
        self.state = self.root / "state"
        self.db = jobs.database(self.state)
        self.addCleanup(self.db.close)
        self.save()

    def save(self):
        self.scope.write_text(json.dumps(self.cfg))
        return load_scope(self.scope)[0]

    def test_crawl_visits_only_approved_paths_and_discards_query_values(self):
        self.cfg["discovery"]["max_requests"] = 2
        self.save()
        report = web_crawl.inventory(self.scope, 1)
        self.assertEqual(Fixture.requests, ["/demo/start", "/demo/reflect"])
        self.assertEqual([p["depth"] for p in report["visited"]], [0, 1])
        self.assertEqual(report["skipped"], [{"path": "/demo/needs", "reason": "needs_exact_path_approval"}])
        self.assertEqual(report["excluded_link_counts"]["other_origin"], 1)
        self.assertNotIn("never-send", json.dumps(report))

    def test_crawl_records_depth_and_budget_and_rejects_invalid_depth_before_io(self):
        for depth, reason in ((0, "depth_limit"), (1, "request_limit")):
            report = web_crawl.inventory(self.scope, depth)
            self.assertIn({"path": "/demo/reflect", "reason": reason}, report["skipped"])
        with self.assertRaises(AuditError):
            web_crawl.inventory(self.scope, -1)
        self.assertEqual(Fixture.requests, ["/demo/start", "/demo/start"])

    def test_crawl_protection_response_stops_without_retry(self):
        Fixture.blocked = True
        with self.assertRaisesRegex(AuditError, "stopped without retry"):
            web_crawl.inventory(self.scope, 1)
        self.assertEqual(Fixture.requests, ["/demo/start"])

    def test_crawl_resolves_document_base_before_checking_origin(self):
        parser = web_discovery._Links(10)
        parser.feed('<base href="https://outside.example/"><base href="/demo/"><a href="/demo/reflect">x</a>')
        row, reason = web_discovery._candidate(self.cfg, "/demo/start", parser.values[0], parser.base_href)
        self.assertIsNone(row)
        self.assertEqual(reason, "other_origin")

    def test_exact_seed_and_no_external_requests(self):
        cfg = self.save()
        planned = web_discovery.plan(cfg)
        self.assertEqual(planned["seeds"], ["/demo/start"])
        jid = web_discovery.run(self.db, self.state, self.scope)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(Fixture.requests, ["/demo/start"])
        self.assertEqual(report["source_counts"]["needs_approval"], 1)
        self.assertEqual(report["source_counts"]["other_origin"], 1)
        self.assertEqual(report["source_counts"]["out_of_scope"], 1)
        urls = web_discovery.snapshot_path(self.state, jid).read_text()
        self.assertIn("/demo/reflect?q=", urls)
        self.assertNotIn("token", urls)
        for fmt in ("md", "json", "sarif"):
            content = reports.render(report, fmt)
            self.assertNotIn("private-example", content)
            self.assertNotIn("never-send", content)
            self.assertNotIn("outside.example", content)
        self.assertIn("Needs path approval", reports.render(report, "md"))

    def test_workflow_detects_weak_and_fixed_fixture(self):
        cfg = self.save()
        planned, _ = workflow.plan(cfg)
        self.assertEqual([x["id"] for x in planned["selected"]],
                         ["web_discover", "web_check"])
        self.assertEqual(planned["selected"][1]["input_from"], "web_discover")
        weak_job = workflow.run(self.db, self.state, self.scope)
        weak = jobs.report_for(self.db, weak_job)
        self.assertEqual([x["status"] for x in weak["workflow_stages"]],
                         ["completed", "completed"])
        self.assertEqual(weak["requests"], 4)
        self.assertEqual({f["rule"] for f in weak["findings"]},
                         {"WEB-MISSING-HEADERS", "WEB-HTML-REFLECTION"})
        self.assertTrue(any(x["path"].endswith("/demo/needs") for x in
                            weak["inventory"]["skipped"]))
        self.assertFalse(any("/demo/needs" in path for path in Fixture.requests))
        self.assertIn("Reviewed inputs", reports.render(weak, "md"))
        Fixture.fixed = True
        fixed_job = workflow.run(self.db, self.state, self.scope)
        fixed = jobs.report_for(self.db, fixed_job)
        self.assertEqual(fixed["findings"], [])
        self.assertEqual(len(reports.compare(weak, fixed)["resolved"]),
                         len(weak["findings"]))
        for fmt in ("md", "json", "sarif"):
            self.assertTrue((self.state / "reports" / weak_job / ("report." + fmt)).is_file())

    def test_scope_mismatch_and_ambiguous_url_source_rejected(self):
        self.cfg["discovery"]["seed_paths"] = ["/demo/needs"]
        with self.assertRaises(AuditError):
            self.save()
        self.cfg["discovery"]["seed_paths"] = ["/demo/start"]
        cfg = self.save()
        with self.assertRaises(AuditError):
            workflow.plan(cfg, target="127.0.0.2")
        urls = self.root / "urls.txt"
        urls.write_text(self.cfg["web_live"]["origin"] + "/demo/start\n")
        with self.assertRaises(AuditError):
            workflow.plan(cfg, urls=urls)

    def test_public_http_discovery_requires_credential_free_opt_in(self):
        self.cfg.pop("workflow")
        self.cfg["web"]["hosts"] = ["lab.example.test"]
        self.cfg["web_live"]["origin"] = "http://lab.example.test"
        with self.assertRaises(AuditError):
            self.save()
        self.cfg["web_live"]["allow_http"] = True
        cfg = self.save()
        self.assertEqual(web_discovery.plan(cfg)["origin"], "http://lab.example.test")

    def test_temporary_connection_error_pauses_and_resumes(self):
        with patch("scopeaudit.web_discovery.urllib.request.build_opener") as builder:
            builder.return_value.open.side_effect = URLError("fixture unreachable")
            with self.assertRaisesRegex(AuditError, "temporarily unreachable"):
                web_discovery.run(self.db, self.state, self.scope)
        row = self.db.execute("SELECT id,status FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()
        self.assertEqual(row["status"], "paused")
        self.assertEqual(Fixture.requests, [])
        web_discovery.run(self.db, self.state, self.scope, jid=row["id"], resume=True)
        self.assertEqual(jobs.job(self.db, row["id"])["status"], "completed")

    def test_live_budget_defers_linked_checks(self):
        self.cfg["web_live"]["max_requests"] = 1
        self.save()
        jid = workflow.run(self.db, self.state, self.scope)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(report["requests"], 2)  # One seed, one baseline.
        self.assertFalse(any("/demo/reflect" in path for path in Fixture.requests))
        self.assertTrue(any("deferred by the live request budget" in row["reason"]
                            for row in report["inventory"]["skipped"]))

    def test_protection_pauses_without_retry(self):
        Fixture.blocked = True
        with self.assertRaises(AuditError):
            workflow.run(self.db, self.state, self.scope)
        parent = self.db.execute("SELECT job FROM job_versions WHERE engine=?",
                                 (workflow.ENGINE,)).fetchone()[0]
        self.assertEqual(jobs.job(self.db, parent)["status"], "paused")
        self.assertEqual(Fixture.requests, ["/demo/start"])

    def test_modified_discovery_snapshot_blocks_resume(self):
        with patch.object(workflow.web_check, "run", side_effect=jobs.Paused("fixture stop")):
            with self.assertRaises(jobs.Paused):
                workflow.run(self.db, self.state, self.scope)
        parent = self.db.execute("SELECT job FROM job_versions WHERE engine=?",
                                 (workflow.ENGINE,)).fetchone()[0]
        child = self.db.execute("SELECT result FROM tasks WHERE job=? AND seq=0",
                                (parent,)).fetchone()[0]
        discovery_job = json.loads(child)["job"]
        web_discovery.snapshot_path(self.state, discovery_job).write_text(
            self.cfg["web_live"]["origin"] + "/demo/start?changed=1\n")
        with self.assertRaisesRegex(AuditError, "snapshot changed"):
            workflow.run(self.db, self.state, self.scope, jid=parent, resume=True)

    def test_completed_seed_survives_resume(self):
        self.cfg["discovery"]["seed_paths"] = ["/demo/start", "/demo/reflect"]
        self.cfg["discovery"]["max_requests"] = 2
        self.save()
        original = jobs.bounded
        calls = 0

        def pause_second(action, args, guard, seconds):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise jobs.Paused("fixture interruption")
            return original(action, args, guard, seconds)

        with patch.object(web_discovery.jobs, "bounded", side_effect=pause_second):
            with self.assertRaises(jobs.Paused):
                web_discovery.run(self.db, self.state, self.scope)
        child = self.db.execute("SELECT job FROM job_versions WHERE engine=?",
                                (web_discovery.ENGINE,)).fetchone()[0]
        self.assertEqual(jobs.job(self.db, child)["status"], "paused")
        web_discovery.run(self.db, self.state, self.scope, jid=child, resume=True)
        self.assertEqual(Fixture.requests.count("/demo/start"), 1)
        self.assertEqual(Fixture.requests.count("/demo/reflect"), 1)


if __name__ == "__main__":
    unittest.main()
