"""Autonomous selection stays within explicit OpenAPI and live request limits."""
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "examples"))
from api_fixture import handler
from scopeaudit import autonomous, dynamic, jobs, reports
from scopeaudit.scope import AuditError, load_scope


class AutonomousAcceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        (self.folder / "repo").mkdir()
        (self.folder / "repo/openapi.yaml").write_text(
            "openapi: 3.0.3\npaths:\n"
            "  /fixtures/headers:\n    get: {responses: {200: {description: ok}}}\n"
            "  /fixtures/item1:\n    get: {responses: {200: {description: ok}}}\n"
            "  /fixtures/notes:\n    post: {responses: {201: {description: ok}}}\n"
            "  /fixtures/notes/{id}:\n    get: {responses: {200: {description: ok}}}\n",
            encoding="utf-8")
        now = datetime.now(timezone.utc)
        self.cfg = {"version": 1, "authorization": {"reference": "LOCAL-AUTO-FIXTURE",
            "from": (now - timedelta(minutes=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat()},
            "repos": [{"id": "fixture", "root": "repo", "directories": ["."],
                       "sources": ["openapi"]}], "provider": {"name": "none"},
            "dynamic": {"base_url": "http://127.0.0.1:8080",
                "accounts": {"owner": {"role": "owner", "token_env": "TEST_OWNER_TOKEN"}},
                "max_requests": 1, "cases": [{"id": "human", "type": "manual",
                    "path": "/fixtures/headers", "method": "GET", "category": "cors", "accounts": []}]},
            "autonomous": {"repo": "fixture", "openapi_file": "openapi.yaml",
                "paths": ["/fixtures/headers"], "account": "owner",
                "required_headers": ["x-content-type-options", "referrer-policy"],
                "max_requests": 1, "min_interval_ms": 200,
                "include_approved_cases": False}}
        self.scope = self.folder / "scope.json"
        self.save()
        self.token = patch.dict(os.environ, {"TEST_OWNER_TOKEN": "owner-demo-token"})
        self.token.start()
        self.addCleanup(self.token.stop)

    def save(self):
        self.scope.write_text(json.dumps(self.cfg), encoding="utf-8")

    def server(self, fixed):
        service = ThreadingHTTPServer(("127.0.0.1", 0), handler(fixed))
        threading.Thread(target=service.serve_forever, daemon=True).start()
        self.addCleanup(service.server_close)
        self.addCleanup(service.shutdown)
        self.cfg["dynamic"]["base_url"] = f"http://127.0.0.1:{service.server_port}"
        self.save()
        return service

    def test_plan_and_weak_fixed_reports(self):
        service = self.server(False)
        cfg, _ = load_scope(self.scope)
        planned = autonomous.plan(cfg)
        self.assertEqual((planned["request_cost"], planned["max_requests"]), (1, 1))
        self.assertEqual([x["path"] for x in planned["selected"]], ["/fixtures/headers"])
        self.assertEqual({x["reason"] for x in planned["skipped"]}, {
            "GET route outside autonomous allowlist.",
            "Non-GET operation needs an explicit fixture case.",
            "Path template needs an owned concrete fixture."})
        state = self.folder / "state"
        db = jobs.database(state)
        self.addCleanup(db.close)
        before = autonomous.run(db, state, self.scope)
        first = jobs.report_for(db, before)
        self.assertEqual((first["requests"], len(first["findings"])), (1, 1))
        self.assertEqual(first["checks"][0]["status"], "failed")
        self.assertEqual(len(first["inventory"]["skipped"]), 3)
        service.RequestHandlerClass = handler(True)
        after = autonomous.run(db, state, self.scope)
        second = jobs.report_for(db, after)
        self.assertEqual((second["requests"], len(second["findings"])), (1, 0))
        self.assertEqual(len(reports.compare(first, second)["resolved"]), 1)
        self.cfg["autonomous"]["include_approved_cases"] = True
        self.save()
        inclusive, _ = load_scope(self.scope)
        expanded = autonomous.plan(inclusive)
        self.assertEqual({case["id"] for case in expanded["selected"]},
                         {"human", planned["selected"][0]["id"]})
        self.assertEqual(expanded["request_cost"], 1)
        for path in (state / "reports").rglob("report.*"):
            self.assertNotIn("owner-demo-token", path.read_text(encoding="utf-8"))
        for fmt in ("md", "json", "sarif"):
            self.assertTrue((state / "reports" / before / ("report." + fmt)).is_file())
        self.assertNotIn("fixture//", reports.render(first, "md"))

    def test_scope_budget_and_template_rejection_before_network(self):
        cfg, _ = load_scope(self.scope)
        cfg["autonomous"]["paths"] = ["/fixtures/absent"]
        with self.assertRaisesRegex(AuditError, "absent from approved OpenAPI"):
            autonomous.plan(cfg)
        cfg["autonomous"]["paths"] = ["/fixtures/notes/{id}"]
        self.cfg["autonomous"]["paths"] = cfg["autonomous"]["paths"]
        self.save()
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        self.cfg["autonomous"]["paths"] = ["/fixtures/headers", "/fixtures/item1"]
        self.save()
        cfg, _ = load_scope(self.scope)
        with self.assertRaisesRegex(AuditError, "Request limit cannot cover"):
            autonomous.plan(cfg)

    def test_rate_limit_and_challenge_halt_without_retry(self):
        self.cfg["autonomous"]["paths"] = ["/fixtures/headers", "/fixtures/item1"]
        self.cfg["autonomous"]["max_requests"] = 2
        self.save()
        cfg, _ = load_scope(self.scope)
        planned = autonomous.plan(cfg)

        class BlockingOpener:
            def __init__(self, code, body):
                self.code, self.body, self.calls = code, body, 0

            def open(self, request, timeout):
                self.calls += 1
                raise urllib.error.HTTPError(request.full_url, self.code, "blocked",
                                             {"Content-Type": "text/html"}, io.BytesIO(self.body))

        for status, body in ((429, b"limit"), (403, b"captcha"), (403, b"blocked")):
            opener = BlockingOpener(status, body)
            with self.subTest(status=status), patch("scopeaudit.dynamic.urllib.request.build_opener",
                                                   return_value=opener):
                with self.assertRaisesRegex(AuditError, "audit stopped without retry"):
                    dynamic.execute(cfg, planned["execution"])
                self.assertEqual(opener.calls, 1)

    def test_provider_outage_keeps_scanner_finding(self):
        self.server(False)
        self.cfg["provider"] = {"name": "ollama", "model": "fixture"}
        self.save()
        state = self.folder / "state"
        db = jobs.database(state)
        self.addCleanup(db.close)
        with patch("scopeaudit.autonomous.network.explain", side_effect=AuditError("Model offline.")):
            jid = autonomous.run(db, state, self.scope)
        report = jobs.report_for(db, jid)
        self.assertEqual(len(report["findings"]), 1)
        self.assertIsNone(report["findings"][0]["model"])
        self.assertTrue(any("Optional interpretation unavailable" in note for note in report["notes"]))

    def test_protection_halts_persisted_job(self):
        class LimitedOpener:
            def open(self, request, timeout):
                raise urllib.error.HTTPError(request.full_url, 429, "limited",
                                             {"Content-Type": "text/plain"}, io.BytesIO(b"limit"))

        state = self.folder / "state"
        db = jobs.database(state)
        self.addCleanup(db.close)
        with patch("scopeaudit.dynamic.urllib.request.build_opener", return_value=LimitedOpener()):
            with self.assertRaisesRegex(AuditError, "audit stopped without retry"):
                autonomous.run(db, state, self.scope)
        row = db.execute("SELECT id,status,reason FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()
        self.assertEqual(row["status"], "paused")
        self.assertIn("Protection or service-limit", row["reason"])
        self.assertIsNone(db.execute("SELECT report FROM jobs WHERE id=?", (row["id"],)).fetchone()[0])
        command = [sys.executable, "-I", str(ROOT / "auditctl"), "--state", str(state),
                   "auto-cycle", str(self.scope)]
        next_tick = subprocess.run(command, text=True, capture_output=True, timeout=10)
        self.assertEqual(next_tick.returncode, 0, next_tick.stderr)
        self.assertIn("schedule paused", next_tick.stdout)
        self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0], 1)

    def test_openapi_change_during_run_is_rejected(self):
        state = self.folder / "state"
        db = jobs.database(state)
        self.addCleanup(db.close)

        def change_spec(*_):
            path = self.folder / "repo/openapi.yaml"
            path.write_text(path.read_text(encoding="utf-8") + "\n# changed\n", encoding="utf-8")
            return [], [], 0

        with patch("scopeaudit.autonomous.dynamic.execute", side_effect=change_spec):
            with self.assertRaisesRegex(AuditError, "OpenAPI input changed"):
                autonomous.run(db, state, self.scope)
        self.assertEqual(db.execute("SELECT status FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()[0],
                         "failed")

    def test_cli_plan_export_and_resume_engine(self):
        self.server(False)
        command = [sys.executable, "-I", str(ROOT / "auditctl"), "--state", str(self.folder / "cli-state")]
        plan = subprocess.run(command + ["auto-plan", str(self.scope)], text=True,
                              capture_output=True, timeout=20)
        self.assertEqual(plan.returncode, 0, plan.stderr)
        self.assertEqual(json.loads(plan.stdout)["request_cost"], 1)
        run = subprocess.run(command + ["auto-audit", str(self.scope)], text=True,
                             capture_output=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        jid = run.stdout.strip()
        for fmt in ("md", "json", "sarif"):
            exported = subprocess.run(command + ["export", jid, "--format", fmt], text=True,
                                      capture_output=True, timeout=10)
            self.assertEqual(exported.returncode, 0, exported.stderr)
            self.assertNotIn("owner-demo-token", exported.stdout)
        status = subprocess.run(command + ["status", jid], text=True, capture_output=True, timeout=10)
        self.assertEqual(json.loads(status.stdout)["status"], "completed")
        combined = subprocess.run(command + ["auto-audit", str(self.scope), "--with-static"],
                                  text=True, capture_output=True, timeout=60)
        self.assertEqual(combined.returncode, 0, combined.stderr)
        both = json.loads(combined.stdout)
        self.assertEqual(set(both), {"static_job", "api_job"})
        self.assertNotEqual(both["static_job"], both["api_job"])

    def test_periodic_cycle_respects_pause_then_recovers_interruption(self):
        self.server(False)
        state = self.folder / "cycle-state"
        db = jobs.database(state)
        self.addCleanup(db.close)
        jid = jobs.create(db, self.scope)
        with db:
            db.execute("INSERT INTO job_versions VALUES(?,?)", (jid, autonomous.ENGINE))
            db.execute("UPDATE jobs SET status='paused',reason='Protection response.' WHERE id=?", (jid,))
        command = [sys.executable, "-I", str(ROOT / "auditctl"), "--state", str(state),
                   "auto-cycle", str(self.scope)]
        paused = subprocess.run(command, text=True, capture_output=True, timeout=10)
        self.assertEqual(paused.returncode, 0, paused.stderr)
        self.assertIn("schedule paused", paused.stdout)
        self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0], 1)
        with db:
            db.execute("UPDATE jobs SET status='interrupted',reason=NULL WHERE id=?", (jid,))
        resumed = subprocess.run(command, text=True, capture_output=True, timeout=30)
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertEqual(resumed.stdout.strip(), jid)
        self.assertEqual(jobs.report_for(db, jid)["requests"], 1)
        same_day = subprocess.run(command, text=True, capture_output=True, timeout=10)
        self.assertEqual(same_day.returncode, 0, same_day.stderr)
        self.assertIn("already attempted today", same_day.stdout)
        self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
