"""Offline coverage never grants additional live scope."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scopeaudit import api_coverage, jobs
from scopeaudit.scope import AuditError, load_scope


class ApiCoverage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        repo = self.root / "repo"
        repo.mkdir()
        self.spec = repo / "openapi.yaml"
        self.spec.write_text("""openapi: 3.0.3
paths:
  /objects/{id}:
    get: {responses: {200: {description: ok}}}
  /search:
    get: {responses: {200: {description: ok}}}
  /search-json:
    post: {responses: {200: {description: ok}}}
  /reflect:
    get: {responses: {200: {description: ok}}}
  /admin:
    get: {responses: {200: {description: ok}}}
""")
        now = datetime.now(timezone.utc)
        scope = {"version": 1, "authorization": {"reference": "LOCAL-COVERAGE",
                 "from": (now - timedelta(minutes=1)).isoformat(),
                 "until": (now + timedelta(hours=1)).isoformat()},
                 "repos": [{"id": "demo", "root": "repo", "directories": ["."],
                            "sources": ["openapi"]}], "provider": {"name": "none"},
                 "dynamic": {"base_url": "http://127.0.0.1:8000",
                             "accounts": {"owner": {"role": "owner", "token_env": "TEST_OWNER_TOKEN"},
                                          "peer": {"role": "peer", "token_env": "TEST_PEER_TOKEN"}},
                             "max_requests": 9,
                             "cases": [
                                 {"id": "object", "type": "access", "path": "/objects/item1",
                                  "owner": "owner", "other": "peer", "denied_status": 403,
                                  "fixture_marker": "item1"},
                                 {"id": "query", "type": "sqli", "path": "/search", "account": "owner",
                                  "parameter": "q", "fixture_marker": "fixturemarker"},
                                 {"id": "body", "type": "sqli", "path": "/search-json", "account": "owner",
                                  "parameter": "q", "fixture_marker": "fixturemarker", "location": "json"},
                                 {"id": "reflection", "type": "html_reflection", "path": "/reflect",
                                  "account": "owner", "parameter": "q"}]}}
        self.scope = self.root / "scope.json"
        self.scope.write_text(json.dumps(scope))

    def test_maps_methods_roles_and_uncovered_operation(self):
        cfg, _ = load_scope(self.scope)
        result = api_coverage.coverage(cfg, "demo", "openapi.yaml")
        self.assertEqual((result["total"], result["planned"], result["uncovered"]), (5, 4, 1))
        object_row = next(row for row in result["operations"] if row["path"] == "/objects/{id}")
        self.assertEqual((object_row["case_ids"], object_row["account_roles"]),
                         (["object"], ["owner", "peer"]))
        self.assertEqual(next(row for row in result["operations"] if row["path"] == "/admin")["status"],
                         "uncovered")
        self.assertNotIn("TEST_OWNER_TOKEN", json.dumps(result))
        process = subprocess.run([sys.executable, "-I", str(ROOT / "auditctl"),
                                  "--state", str(self.root / "state"), "api-coverage",
                                  str(self.scope), "--repo", "demo", "--file", "openapi.yaml"],
                                 text=True, capture_output=True, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout)["uncovered"], 1)

    def test_rejects_unapproved_spec_and_alias(self):
        cfg, _ = load_scope(self.scope)
        with self.assertRaises(AuditError):
            api_coverage.coverage(cfg, "demo", "outside.yaml")
        self.spec.write_text("openapi: 3.0.3\npaths: &paths {}\nother: *paths\n")
        with self.assertRaises(AuditError):
            api_coverage.coverage(cfg, "demo", "openapi.yaml")
        self.spec.write_text("openapi: 3.0.3\npaths:\n  /same: {get: {}}\n  /same: {post: {}}\n")
        with self.assertRaises(AuditError):
            api_coverage.coverage(cfg, "demo", "openapi.yaml")

    def test_attaches_completed_case_evidence_without_claiming_security(self):
        cfg, _ = load_scope(self.scope)
        report = {"policy": jobs.digest(json.dumps(cfg["dynamic"], sort_keys=True).encode()),
                  "checks": [{"id": "object", "status": "passed", "evidence_id": "ev-object"},
                             {"id": "query", "status": "failed", "evidence_id": "ev-query"},
                             {"id": "body", "status": "needs_review", "evidence_id": "ev-body"}]}
        result = api_coverage.coverage(cfg, "demo", "openapi.yaml", report)
        self.assertEqual((result["tested"], result["needs_review"], result["planned"], result["uncovered"]),
                         (2, 1, 1, 1))
        query = next(row for row in result["operations"] if row["path"] == "/search")
        self.assertEqual((query["check_statuses"], query["evidence_ids"]),
                         ({"query": "failed"}, ["ev-query"]))
        report["policy"] = "wrong"
        with self.assertRaises(AuditError):
            api_coverage.coverage(cfg, "demo", "openapi.yaml", report)

    def test_manual_category_stays_unverified(self):
        raw = json.loads(self.scope.read_text())
        raw["dynamic"]["cases"].append({"id": "admin_review", "type": "manual",
            "path": "/admin", "method": "GET", "category": "business_logic", "accounts": ["owner"]})
        self.scope.write_text(json.dumps(raw))
        cfg, _ = load_scope(self.scope)
        result = api_coverage.coverage(cfg, "demo", "openapi.yaml")
        row = next(x for x in result["operations"] if x["path"] == "/admin")
        self.assertEqual((row["status"], row["manual_categories"], result["manual_required"]),
                         ("manual_required", ["business_logic"], 1))


if __name__ == "__main__":
    unittest.main()
