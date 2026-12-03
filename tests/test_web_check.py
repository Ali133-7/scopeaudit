"""Bounded live web review on a disposable loopback fixture only."""
import json
import os
import ssl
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

from scopeaudit import jobs, reports, web_check
from scopeaudit.scope import AuditError, load_scope


class Fixture(BaseHTTPRequestHandler):
    fixed = False
    blocked = False
    received = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.received.append(self.path)
        if self.blocked:
            status, body, kind = 429, "", "text/plain"
        elif self.headers.get("Authorization") != "Bearer local-test-secret":
            status, body, kind = 401, "", "text/plain"
        elif urlsplit(self.path).path == "/fixtures/reflect":
            value = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            status, body, kind = 200, "<main>" + (escape(value) if self.fixed else value) + "</main>", "text/html"
        elif urlsplit(self.path).path == "/fixtures/headers":
            status, body, kind = 200, "{}", "application/json"
        else:
            status, body, kind = 404, "", "text/plain"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if self.fixed:
            self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)


class WebCheck(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        Fixture.fixed = Fixture.blocked = False
        Fixture.received = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        now = datetime.now(timezone.utc)
        origin = "http://127.0.0.1:" + str(self.server.server_port)
        self.cfg = {"version": 1, "authorization": {
            "reference": "LOCAL-WEB-FIXTURE",
            "from": (now - timedelta(minutes=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat()},
            "repos": [], "provider": {"name": "none"},
            "web": {"hosts": ["127.0.0.1"], "path_prefixes": ["/fixtures"],
                    "max_urls": 10},
            "web_live": {"origin": origin,
                         "paths": ["/fixtures/reflect", "/fixtures/headers"],
                         "required_headers": ["x-content-type-options"],
                         "max_requests": 3, "min_interval_ms": 500,
                         "reflect_queries": True, "token_env": "WEB_TEST_TOKEN"},
            "limits": {"job_seconds": 20, "task_seconds": 15, "retries": 0}}
        self.scope = self.root / "scope.json"
        self.scope.write_text(json.dumps(self.cfg))
        self.urls = self.root / "urls.txt"
        self.urls.write_text("\n".join([
            origin + "/fixtures/reflect?q=private-value&token=do-not-send",
            origin + "/fixtures/headers",
            "https://outside.example/fixtures/reflect?q=excluded",
        ]))
        self.db = jobs.database(self.root / "state")
        self.addCleanup(self.db.close)
        self.token = patch.dict(os.environ, {"WEB_TEST_TOKEN": "local-test-secret"})
        self.token.start()
        self.addCleanup(self.token.stop)

    def test_plan_strips_values_and_limits_routes(self):
        cfg, _ = load_scope(self.scope)
        planned = web_check.plan(cfg, self.urls)
        self.assertEqual(planned["request_cost"], 3)
        self.assertEqual([r["path"] for r in planned["selected"]],
                         ["/fixtures/reflect", "/fixtures/headers"])
        self.assertEqual(planned["selected"][0]["parameters"], ["q"])
        self.assertEqual(planned["source_counts"]["out_of_scope"], 1)
        self.assertNotIn("private-value", json.dumps(planned))
        self.assertNotIn("do-not-send", json.dumps(planned))
        self.assertEqual(Fixture.received, [])
        self.cfg["web_live"]["max_requests"] = 2
        self.scope.write_text(json.dumps(self.cfg))
        with self.assertRaisesRegex(AuditError, "budget"):
            web_check.plan(load_scope(self.scope)[0], self.urls)

    def test_foreign_origin_route_is_not_replayed_to_live_origin(self):
        cfg, _ = load_scope(self.scope)
        source = self.root / "other-origin.txt"
        source.write_text("https://127.0.0.1/fixtures/reflect?q=secret\n" +
                          self.cfg["web_live"]["origin"] + "/fixtures/headers\n")
        planned = web_check.plan(cfg, source)
        self.assertEqual([row["path"] for row in planned["selected"]], ["/fixtures/headers"])
        self.assertEqual(len(planned["skipped"]), 1)

    def test_public_http_requires_opt_in_and_forbids_credentials(self):
        self.cfg["web"]["hosts"] = ["lab.example.test"]
        self.cfg["web_live"]["origin"] = "http://lab.example.test"
        self.cfg["web_live"].pop("token_env")
        self.scope.write_text(json.dumps(self.cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        self.cfg["web_live"]["allow_http"] = True
        self.scope.write_text(json.dumps(self.cfg))
        self.assertEqual(load_scope(self.scope)[0]["web_live"]["origin"],
                         "http://lab.example.test")
        self.cfg["web_live"]["origin"] = "http://lab.example.test:8080"
        self.scope.write_text(json.dumps(self.cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        self.cfg["web_live"]["origin"] = "http://lab.example.test"
        self.cfg["web_live"]["token_env"] = "WEB_TEST_TOKEN"
        self.scope.write_text(json.dumps(self.cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)

    def test_connection_error_pauses_then_resumes(self):
        with patch("scopeaudit.web_check.urllib.request.build_opener") as builder:
            builder.return_value.open.side_effect = URLError("fixture unreachable")
            with self.assertRaisesRegex(AuditError, "temporarily unreachable"):
                web_check.run(self.db, self.root / "state", self.scope, self.urls)
        row = self.db.execute("SELECT id,status FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()
        self.assertEqual(row["status"], "paused")
        self.assertEqual(Fixture.received, [])
        web_check.run(self.db, self.root / "state", self.scope, jid=row["id"], resume=True)
        self.assertEqual(jobs.job(self.db, row["id"])["status"], "completed")

    def test_tls_certificate_error_is_not_treated_as_temporary(self):
        with patch("scopeaudit.web_check.urllib.request.build_opener") as builder:
            builder.return_value.open.side_effect = URLError(
                ssl.SSLCertVerificationError("fixture certificate invalid"))
            with self.assertRaisesRegex(AuditError, "TLS certificate"):
                web_check.run(self.db, self.root / "state", self.scope, self.urls)
        row = self.db.execute("SELECT status FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()
        self.assertEqual(row["status"], "failed")

    def test_weak_fixed_reports_and_comparison(self):
        before = web_check.run(self.db, self.root / "state", self.scope, self.urls)
        weak = jobs.report_for(self.db, before)
        self.assertEqual((weak["requests"], len(weak["findings"])), (3, 3))
        self.assertEqual({f["rule"] for f in weak["findings"]},
                         {"WEB-MISSING-HEADERS", "WEB-HTML-REFLECTION"})
        self.assertTrue(all(f["evidence"][0]["id"] for f in weak["findings"]))
        self.assertTrue(all(f["triage_state"] == "needs_review" for f in weak["findings"]))
        Fixture.fixed = True
        after = web_check.run(self.db, self.root / "state", self.scope, self.urls)
        clean = jobs.report_for(self.db, after)
        self.assertEqual((clean["requests"], len(clean["findings"])), (3, 0))
        delta = reports.compare(weak, clean)
        self.assertEqual((len(delta["resolved"]), len(delta["needs_review"])), (3, 0))
        self.assertEqual(len(Fixture.received), 6)
        for output in (reports.render(weak, "md"), reports.render(weak, "json"),
                       reports.render(weak, "sarif")):
            self.assertNotIn("local-test-secret", output)
            self.assertNotIn("private-value", output)
            self.assertNotIn("do-not-send", output)
            self.assertIn("WEB-HTML-REFLECTION", output)
        self.assertEqual(weak["source_counts"]["out_of_scope"], 1)

    def test_protection_pauses_and_resume_rechecks(self):
        Fixture.blocked = True
        with self.assertRaisesRegex(AuditError, "Protection"):
            web_check.run(self.db, self.root / "state", self.scope, self.urls)
        row = self.db.execute("SELECT id,status FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()
        self.assertEqual(row["status"], "paused")
        self.assertEqual(len(Fixture.received), 1)
        Fixture.blocked = False
        web_check.run(self.db, self.root / "state", self.scope,
                      jid=row["id"], resume=True)
        self.assertEqual(jobs.job(self.db, row["id"])["status"], "completed")
        self.assertEqual(len(Fixture.received), 4)

    def test_model_outage_keeps_tool_findings(self):
        self.cfg["provider"] = {"name": "ollama", "model": "fixture-model"}
        self.scope.write_text(json.dumps(self.cfg))
        with patch("scopeaudit.network.explain", side_effect=AuditError("Model offline.")):
            jid = web_check.run(self.db, self.root / "state", self.scope, self.urls)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(len(report["findings"]), 3)
        self.assertTrue(any("Model offline" in note for note in report["notes"]))

    def test_changed_url_evidence_prevents_resume(self):
        Fixture.blocked = True
        with self.assertRaises(AuditError):
            web_check.run(self.db, self.root / "state", self.scope, self.urls)
        jid = self.db.execute("SELECT id FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()[0]
        Fixture.blocked = False
        self.urls.write_text(self.urls.read_text() + "\n" +
                             self.cfg["web_live"]["origin"] + "/fixtures/headers")
        with self.assertRaisesRegex(AuditError, "changed"):
            web_check.run(self.db, self.root / "state", self.scope, jid=jid, resume=True)
        self.assertEqual(len(Fixture.received), 1)
        self.assertEqual(jobs.job(self.db, jid)["status"], "paused")


if __name__ == "__main__":
    unittest.main()
