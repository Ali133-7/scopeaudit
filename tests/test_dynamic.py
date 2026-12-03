"""Bounded API acceptance tests with two simulated fixture accounts."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scopeaudit import dynamic, jobs, reports, tool_guidance
from scopeaudit.scope import AuditError, load_scope
from examples.api_fixture import handler


class FixtureResponse:
    def __init__(self, status, body, content_type="application/json", headers=None):
        self.status = status
        self.body = body.encode()
        self.headers = {"Content-Type": content_type, **(headers or {})}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def read(self, limit):
        return self.body[:limit]


class FixtureOpener:
    weak = True
    notes = {}

    def open(self, request, timeout):
        assert timeout <= 10
        uri = urlsplit(request.full_url)
        assert uri.scheme == "http" and uri.hostname == "127.0.0.1" and uri.port == 8000
        auth = request.get_header("Authorization")
        if uri.path == "/public-leak":
            allowed = auth == "Bearer owner-secret" or self.weak
            return FixtureResponse(200 if allowed else 401, '{"id":"publicleak"}' if allowed else "{}")
        assert auth in {"Bearer owner-secret", "Bearer peer-secret"}
        if uri.path == "/object/item1":
            allowed = request.get_header("Authorization") == "Bearer owner-secret" or self.weak
            return FixtureResponse(200 if allowed else 403, '{"id":"item1"}' if allowed else "{}")
        if uri.path == "/search":
            query = parse_qs(uri.query).get("q", [""])[0]
            body = "{}" if self.weak and "' AND " in query else '{"name":"fixturemarker"}'
            return FixtureResponse(200, body)
        if uri.path == "/search-json" and request.get_method() == "POST":
            query = json.loads(request.data).get("q", "")
            body = "{}" if self.weak and "' AND " in query else '{"name":"fixturemarker"}'
            return FixtureResponse(200, body)
        if uri.path == "/reflect":
            from html import escape
            query = parse_qs(uri.query).get("q", [""])[0]
            return FixtureResponse(200, "<main>" + (query if self.weak else escape(query)) + "</main>", "text/html")
        if uri.path == "/headers":
            headers = {} if self.weak else {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin"}
            return FixtureResponse(200, '{"ok":true}', headers=headers)
        if uri.path == "/session":
            attributes = "HttpOnly" if self.weak else "Secure; HttpOnly; SameSite=Lax"
            return FixtureResponse(200, '{"ok":true}', headers={
                "Set-Cookie": "session=private-cookie-value; " + attributes})
        if uri.path == "/notes" and request.get_method() == "POST":
            self.notes["fixture1"] = json.loads(request.data)["body"]
            return FixtureResponse(201, '{"id":"fixture1"}')
        if uri.path == "/notes/fixture1" and request.get_method() == "GET":
            from html import escape
            value = self.notes.get("fixture1")
            return FixtureResponse(200 if value is not None else 404,
                                   value if self.weak else escape(value), "text/html")
        if uri.path == "/notes/fixture1" and request.get_method() == "DELETE":
            self.notes.pop("fixture1", None)
            return FixtureResponse(204, "")
        return FixtureResponse(404, "{}")


class DynamicAcceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.api = FixtureOpener()
        self.api.weak = True
        self.api.notes = {}
        self.opener_patch = patch("scopeaudit.dynamic.urllib.request.build_opener", return_value=self.api)
        self.opener_patch.start()
        self.addCleanup(self.opener_patch.stop)
        self.folder = Path(self.tmp.name)
        (self.folder / "repo").mkdir()
        current = datetime.now(timezone.utc)
        cfg = {"version": 1, "authorization": {"reference": "LOCAL-API-FIXTURE",
               "from": (current - timedelta(minutes=1)).isoformat(),
               "until": (current + timedelta(hours=1)).isoformat()},
               "repos": [{"id": "demo", "root": "repo", "directories": ["."], "sources": ["source"]}],
               "provider": {"name": "none"},
               "dynamic": {"base_url": "http://127.0.0.1:8000",
                           "accounts": {"owner": {"role": "owner", "token_env": "TEST_OWNER_TOKEN"},
                                        "peer": {"role": "peer", "token_env": "TEST_PEER_TOKEN"}},
                           "max_requests": 8, "cases": [
                               {"id": "object", "type": "access", "path": "/object/item1",
                                "owner": "owner", "other": "peer", "denied_status": 403,
                                "fixture_marker": "item1"},
                               {"id": "search", "type": "sqli", "path": "/search", "account": "owner",
                                "parameter": "q", "fixture_marker": "fixturemarker"},
                               {"id": "note", "type": "stored_xss", "write_path": "/notes",
                                "read_path": "/notes/{id}", "delete_path": "/notes/{id}",
                                "writer": "owner", "viewer": "peer", "field": "body"}]}}
        self.scope = self.folder / "scope.json"
        self.scope.write_text(json.dumps(cfg))
        self.env = patch.dict(os.environ, {"TEST_OWNER_TOKEN": "owner-secret",
                                        "TEST_PEER_TOKEN": "peer-secret"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_detect_fix_and_redact(self):
        db = jobs.database(self.folder / "state")
        self.addCleanup(db.close)
        bad = dynamic.run(db, self.folder / "state", self.scope)
        first = jobs.report_for(db, bad)
        self.assertEqual({x["status"] for x in first["checks"]}, {"failed"})
        self.assertEqual(len(first["findings"]), 3)
        self.assertEqual(first["requests"], 8)
        self.api.weak = False
        good = dynamic.run(db, self.folder / "state", self.scope)
        second = jobs.report_for(db, good)
        self.assertEqual({x["status"] for x in second["checks"]}, {"passed"})
        self.assertEqual(len(second["findings"]), 0)
        self.assertEqual(len(reports.compare(first, second)["resolved"]), 3)
        for report_file in (self.folder / "state/reports").rglob("*"):
            if report_file.is_file():
                data = report_file.read_bytes()
                for secret in (b"owner-secret", b"peer-secret", b"__scopeaudit_marker"):
                    self.assertNotIn(secret, data)

    def test_scope_rejection(self):
        cfg = json.loads(self.scope.read_text())
        cfg["dynamic"]["base_url"] = "http://example.com"
        self.scope.write_text(json.dumps(cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        cfg = json.loads(self.scope.read_text())
        cfg["dynamic"]["cases"] = [{"id": "headers", "type": "headers", "path": "/headers",
            "account": "owner", "required_headers": ["set-cookie"]}]
        self.scope.write_text(json.dumps(cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        cfg["dynamic"]["base_url"] = "http://127.0.0.1:8000"
        cfg["dynamic"]["cases"][0]["required_headers"] = ["referrer-policy"]
        cfg["dynamic"]["cases"][0]["path"] = "//other.example/"
        self.scope.write_text(json.dumps(cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)

    def test_json_sql_and_inert_reflection_detect_and_fix(self):
        cfg, _ = load_scope(self.scope)
        cfg["dynamic"]["cases"] = [
            {"id": "json_search", "type": "sqli", "path": "/search-json", "account": "owner",
             "parameter": "q", "fixture_marker": "fixturemarker", "location": "json"},
            {"id": "reflection", "type": "html_reflection", "path": "/reflect",
             "account": "owner", "parameter": "q"},
        ]
        cfg["dynamic"]["max_requests"] = 4
        checks, findings, count = dynamic.execute(cfg, cfg["dynamic"])
        self.assertEqual((count, [c["status"] for c in checks]), (4, ["failed", "failed"]))
        self.assertEqual({f["rule"] for f in findings}, {"API-SQLI", "API-HTML-REFLECTION"})
        self.assertEqual(next(f for f in findings if f["rule"] == "API-HTML-REFLECTION")["severity"], "medium")
        self.assertNotIn("<sa-probe", json.dumps(checks))
        self.api.weak = False
        checks, findings, count = dynamic.execute(cfg, cfg["dynamic"])
        self.assertEqual((count, [c["status"] for c in checks], findings), (4, ["passed", "passed"], []))

    def test_anonymous_headers_and_manual_review(self):
        cfg, _ = load_scope(self.scope)
        cfg["dynamic"]["cases"] = [
            {"id": "anonymous", "type": "anonymous_access", "path": "/public-leak",
             "owner": "owner", "denied_status": 401, "fixture_marker": "publicleak"},
            {"id": "required_headers", "type": "headers", "path": "/headers", "account": "owner",
             "required_headers": ["x-content-type-options", "referrer-policy"]},
            {"id": "dom_review", "type": "manual", "path": "/manual", "method": "GET",
             "category": "dom_xss", "accounts": []},
        ]
        cfg["dynamic"]["max_requests"] = 3
        checks, findings, count = dynamic.execute(cfg, cfg["dynamic"])
        self.assertEqual((count, [c["status"] for c in checks]), (3, ["failed", "failed", "needs_review"]))
        self.assertEqual({f["rule"] for f in findings}, {"API-ANONYMOUS-ACCESS", "API-REQUIRED-HEADERS"})
        self.assertIsNone(checks[2]["evidence_id"])
        self.assertNotIn("nosniff", json.dumps(checks))
        self.api.weak = False
        checks, findings, count = dynamic.execute(cfg, cfg["dynamic"])
        self.assertEqual((count, [c["status"] for c in checks], findings),
                         (3, ["passed", "passed", "needs_review"], []))

    def test_named_cookie_flags_detect_fix_and_never_report_value(self):
        cfg, _ = load_scope(self.scope)
        case = {"id": "session_cookie", "type": "cookie_flags", "path": "/session",
                "account": "owner", "cookie": "session", "same_site": "Lax"}
        cfg["dynamic"]["cases"] = [case]
        cfg["dynamic"]["max_requests"] = 1
        checks, findings, count = dynamic.execute(cfg, cfg["dynamic"])
        self.assertEqual((count, checks[0]["status"], findings[0]["rule"]),
                         (1, "failed", "API-COOKIE-FLAGS"))
        self.assertEqual(checks[0]["facts"]["missing_attributes"],
                         ["SameSite=Lax", "Secure"])
        self.assertNotIn("private-cookie-value", json.dumps([checks, findings]))
        self.scope.write_text(json.dumps(cfg))
        db = jobs.database(self.folder / "cookie-state")
        self.addCleanup(db.close)
        before = jobs.report_for(db, dynamic.run(db, self.folder / "cookie-state", self.scope))
        self.api.weak = False
        checks, findings, count = dynamic.execute(cfg, cfg["dynamic"])
        self.assertEqual((count, checks[0]["status"], findings), (1, "passed", []))
        after = jobs.report_for(db, dynamic.run(db, self.folder / "cookie-state", self.scope))
        self.assertEqual(len(reports.compare(before, after)["resolved"]), 1)
        for output in (self.folder / "cookie-state/reports").rglob("*"):
            if output.is_file():
                self.assertNotIn("private-cookie-value", output.read_text())
        cfg["dynamic"]["cases"][0]["cookie"] = "not-issued"
        checks, findings, _ = dynamic.execute(cfg, cfg["dynamic"])
        self.assertEqual((checks[0]["status"], findings), ("needs_review", []))

    def test_cookie_case_rejects_unbounded_or_invalid_policy(self):
        cfg = json.loads(self.scope.read_text())
        cfg["dynamic"]["cases"] = [{"id": "cookie", "type": "cookie_flags",
                                     "path": "/session", "account": "owner",
                                     "cookie": "session", "same_site": "Lax"}]
        cfg["dynamic"]["max_requests"] = 1
        for field, value in (("path", "//other.example/session"),
                             ("same_site", "Unrestricted"), ("cookie", "token=value")):
            changed = json.loads(json.dumps(cfg))
            changed["dynamic"]["cases"][0][field] = value
            self.scope.write_text(json.dumps(changed))
            with self.assertRaises(AuditError):
                load_scope(self.scope)

    def test_new_case_scope_and_budget_rejection(self):
        cfg = json.loads(self.scope.read_text())
        cfg["dynamic"]["cases"] = [{"id": "json_search", "type": "sqli", "path": "/search-json",
            "account": "owner", "parameter": "q", "fixture_marker": "fixturemarker", "location": "header"}]
        self.scope.write_text(json.dumps(cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        cfg["dynamic"]["cases"][0]["location"] = "json"
        cfg["dynamic"]["max_requests"] = 2
        self.scope.write_text(json.dumps(cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        cfg["dynamic"]["max_requests"] = 3
        cfg["dynamic"]["cases"][0]["path"] = "//other.example/"
        self.scope.write_text(json.dumps(cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)

    def test_paused_api_job_resumes(self):
        db = jobs.database(self.folder / "state")
        self.addCleanup(db.close)
        jid = jobs.create(db, self.scope)
        with db:
            db.execute("UPDATE jobs SET stop=1 WHERE id=?", (jid,))
        with self.assertRaises(jobs.Paused):
            dynamic.run(db, self.folder / "state", self.scope, jid=jid)
        self.assertEqual(jobs.job(db, jid)["status"], "paused")
        self.assertEqual(dynamic.run(db, self.folder / "state", self.scope, jid=jid, resume=True), jid)
        self.assertEqual(jobs.job(db, jid)["status"], "completed")

    def test_real_loopback_transport_when_available(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(False))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            try:
                with socket.create_connection(server.server_address, timeout=1):
                    pass
            except OSError:
                self.skipTest("This WSL runtime cannot connect to its own loopback listener.")
            cfg, _ = load_scope(self.scope)
            cfg["dynamic"]["base_url"] = f"http://127.0.0.1:{server.server_port}"
            cfg["dynamic"]["cases"] = [{"id": "object", "type": "access",
                "path": "/fixtures/item1", "owner": "owner", "other": "peer",
                "denied_status": 403, "fixture_marker": "item1"}]
            cfg["dynamic"]["max_requests"] = 2
            self.opener_patch.stop()
            with patch.dict(os.environ, {"TEST_OWNER_TOKEN": "owner-demo-token",
                                      "TEST_PEER_TOKEN": "peer-demo-token"}):
                checks, findings, requests = dynamic.execute(cfg, cfg["dynamic"])
            self.assertEqual((checks[0]["status"], len(findings), requests), ("failed", 1, 2))
        finally:
            server.shutdown()
            server.server_close()

    def test_real_loopback_extended_cli_and_compare(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(False))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cfg = json.loads(self.scope.read_text())
            cfg["dynamic"]["base_url"] = f"http://127.0.0.1:{server.server_port}"
            cfg["dynamic"]["cases"] = [
                {"id": "json_search", "type": "sqli", "path": "/fixtures/search-json",
                 "account": "owner", "parameter": "q", "fixture_marker": "fixturemarker", "location": "json"},
                {"id": "reflection", "type": "html_reflection", "path": "/fixtures/reflect",
                 "account": "owner", "parameter": "q"},
                {"id": "anonymous", "type": "anonymous_access", "path": "/fixtures/public-leak",
                 "owner": "owner", "denied_status": 401, "fixture_marker": "publicleak"},
                {"id": "required_headers", "type": "headers", "path": "/fixtures/headers",
                 "account": "owner", "required_headers": ["x-content-type-options", "referrer-policy"]},
                {"id": "dom_review", "type": "manual", "path": "/fixtures/manual-review",
                 "method": "GET", "category": "dom_xss", "accounts": []},
            ]
            cfg["dynamic"]["max_requests"] = 7
            cfg["repos"][0]["sources"].append("openapi")
            (self.folder / "repo/openapi.yaml").write_text(
                "openapi: 3.0.3\npaths:\n"
                "  /fixtures/search-json:\n    post: {responses: {200: {description: ok}}}\n"
                "  /fixtures/reflect:\n    get: {responses: {200: {description: ok}}}\n"
                "  /fixtures/public-leak:\n    get: {responses: {200: {description: ok}}}\n"
                "  /fixtures/headers:\n    get: {responses: {200: {description: ok}}}\n"
                "  /fixtures/manual-review:\n    get: {responses: {200: {description: ok}}}\n"
                "  /fixtures/uncovered:\n    get: {responses: {200: {description: ok}}}\n")
            self.scope.write_text(json.dumps(cfg))
            env = {**os.environ, "TEST_OWNER_TOKEN": "owner-demo-token", "TEST_PEER_TOKEN": "peer-demo-token"}
            command = [sys.executable, "-I", str(ROOT / "auditctl"), "--state", str(self.folder / "cli-state")]
            def cli(*args):
                process = subprocess.run(command + list(args), env=env, text=True,
                                         capture_output=True, timeout=20)
                self.assertEqual(process.returncode, 0, process.stderr)
                return process.stdout.strip()
            before = cli("api-test", str(self.scope))
            first = json.loads(cli("export", before, "--format", "json"))
            self.assertEqual([check["status"] for check in first["checks"]],
                             ["failed", "failed", "failed", "failed", "needs_review"])
            self.assertEqual(first["requests"], 7)
            coverage = json.loads(cli("api-coverage", str(self.scope), "--repo", "demo",
                                      "--file", "openapi.yaml", "--job", before))
            self.assertEqual((coverage["tested"], coverage["manual_required"], coverage["uncovered"]),
                             (4, 1, 1))
            server.RequestHandlerClass = handler(True)
            after = cli("api-test", str(self.scope))
            second = json.loads(cli("export", after, "--format", "json"))
            self.assertEqual([check["status"] for check in second["checks"]],
                             ["passed", "passed", "passed", "passed", "needs_review"])
            self.assertEqual(len(json.loads(cli("compare", before, after))["resolved"]), 4)
            self.assertNotIn("owner-demo-token", json.dumps(first) + json.dumps(second))
        finally:
            server.shutdown()
            server.server_close()

    def test_tool_guidance_is_scoped_and_contains_no_credentials(self):
        cfg, _ = load_scope(self.scope)
        plans = tool_guidance.plans(cfg)
        self.assertEqual({p["case_id"] for p in plans}, {"object", "search", "note"})
        sql = tool_guidance.plans(cfg, "search")[0]
        self.assertEqual([t["id"] for t in sql["tools"]], ["scopeaudit-api", "sqlmap"])
        self.assertEqual(sql["external_execution"], "manual-only")
        self.assertEqual(sql["request_cost"], 3)
        self.assertNotIn("owner-secret", json.dumps(plans))
        self.assertNotIn("peer-secret", json.dumps(plans))
        cfg["dynamic"]["cases"].append({"id": "manual_review", "type": "manual",
            "path": "/manual", "method": "GET", "category": "cors", "accounts": []})
        manual = tool_guidance.plans(cfg, "manual_review")[0]
        self.assertEqual((manual["request_cost"], manual["review_category"], manual["tools"][0]["id"]),
                         (0, "cors", "human-review"))
        self.assertIn("disallowed test origin", manual["success_criterion"])
        with self.assertRaises(AuditError):
            tool_guidance.plans(cfg, "not-approved")
        result = subprocess.run([sys.executable, "-I", str(ROOT / "auditctl"),
                                 "--state", str(self.folder / "plan-state"), "tool-plan",
                                 str(self.scope), "--case", "search"],
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)["plans"]), 1)
        self.assertNotIn("owner-secret", result.stdout)

    def test_catalog_cli_lists_bounded_and_manual_cases(self):
        result = subprocess.run([sys.executable, "-I", str(ROOT / "auditctl"),
                                 "--state", str(self.folder / "catalog-state"), "test-catalog"],
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = json.loads(result.stdout)
        automated = {case["type"]: case["requests"] for case in catalog["automated_fixture_cases"]}
        self.assertEqual(automated["anonymous_access"], 2)
        self.assertEqual(automated["headers"], 1)
        self.assertEqual(automated["cookie_flags"], 1)
        self.assertEqual(len(catalog["manual_categories"]), 25)
        self.assertIn("dom_xss", {case["id"] for case in catalog["manual_categories"]})
        self.assertNotIn("owner-secret", result.stdout)


if __name__ == "__main__":
    unittest.main()
