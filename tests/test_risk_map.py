"""Methodology mapping reports sample evidence and gaps without live traffic."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scopeaudit import jobs, risk_map
from scopeaudit.scope import AuditError, load_scope


class RiskMap(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "openapi.yaml").write_text("""openapi: 3.0.3
paths:
  /objects/{id}: {get: {responses: {200: {description: ok}}}}
  /session: {get: {responses: {200: {description: ok}}}}
  /search: {get: {responses: {200: {description: ok}}}}
  /admin: {post: {responses: {200: {description: ok}}}}
""")
        now = datetime.now(timezone.utc)
        self.scope = self.root / "scope.json"
        self.scope.write_text(json.dumps({"version": 1, "authorization": {
            "reference": "LOCAL-RISK-MAP", "from": (now - timedelta(minutes=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat()},
            "repos": [{"id": "demo", "root": "repo", "directories": ["."],
                       "sources": ["openapi"]}], "provider": {"name": "none"},
            "dynamic": {"base_url": "http://127.0.0.1:8000", "accounts": {
                "owner": {"role": "owner", "token_env": "TEST_OWNER_TOKEN"},
                "peer": {"role": "peer", "token_env": "TEST_PEER_TOKEN"}},
                "max_requests": 6, "cases": [
                    {"id": "object", "type": "access", "path": "/objects/item1",
                     "owner": "owner", "other": "peer", "denied_status": 403,
                     "fixture_marker": "item1"},
                    {"id": "session", "type": "cookie_flags", "path": "/session",
                     "account": "owner", "cookie": "sid", "same_site": "Lax"},
                    {"id": "search", "type": "sqli", "path": "/search", "account": "owner",
                     "parameter": "q", "fixture_marker": "fixturemarker"},
                    {"id": "admin", "type": "manual", "path": "/admin", "method": "POST",
                     "category": "function_authorization", "accounts": ["owner", "peer"]}]}}))

    def test_all_official_risks_and_domains_show_gaps(self):
        cfg, _ = load_scope(self.scope)
        mapped = risk_map.build(cfg, "demo", "openapi.yaml")
        self.assertEqual((len(mapped["api_risks"]), len(mapped["wstg_domains"])), (10, 11))
        risks = {row["id"]: row for row in mapped["api_risks"]}
        self.assertEqual(risks["API1:2023"]["outcome"], "planned")
        self.assertEqual(risks["API3:2023"]["outcome"], "unassessed")
        self.assertEqual(risks["API5:2023"]["outcome"], "manual_required")
        self.assertEqual(mapped["operation_coverage"]["planned"], 3)
        self.assertEqual(mapped["operation_coverage"]["manual_required"], 1)
        result = subprocess.run([sys.executable, "-I", str(ROOT / "auditctl"),
                                 "--state", str(self.root / "state"), "api-risk-map",
                                 str(self.scope), "--repo", "demo", "--file", "openapi.yaml",
                                 "--format", "md"], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("API3:2023", result.stdout)
        self.assertIn("unassessed", result.stdout)

    def test_completed_sample_evidence_does_not_claim_complete_risk(self):
        cfg, signature = load_scope(self.scope)
        report = {"scope_sha256": signature,
                  "policy": jobs.digest(json.dumps(cfg["dynamic"], sort_keys=True).encode()),
                  "checks": [{"id": "object", "status": "failed", "evidence_id": "ev-object"},
                             {"id": "session", "status": "passed", "evidence_id": "ev-session"},
                             {"id": "search", "status": "passed", "evidence_id": "ev-search"},
                             {"id": "admin", "status": "needs_review", "evidence_id": None}]}
        mapped = risk_map.build(cfg, "demo", "openapi.yaml", report, signature)
        risks = {row["id"]: row for row in mapped["api_risks"]}
        self.assertEqual((risks["API1:2023"]["outcome"], risks["API1:2023"]["evidence_refs"]),
                         ("lead", ["ev-object"]))
        self.assertEqual(risks["API2:2023"]["outcome"], "sample_passed")
        self.assertEqual(risks["API5:2023"]["outcome"], "manual_required")
        self.assertEqual(mapped["operation_coverage"]["tested"], 3)
        self.assertIn("does not verify a whole risk category", mapped["note"])
        report["scope_sha256"] = "other"
        with self.assertRaises(AuditError):
            risk_map.build(cfg, "demo", "openapi.yaml", report, signature)
        report["scope_sha256"] = signature
        report["policy"] = "wrong"
        with self.assertRaises(AuditError):
            risk_map.build(cfg, "demo", "openapi.yaml", report, signature)

    def test_disabled_fixture_cases_do_not_appear_planned(self):
        raw = json.loads(self.scope.read_text())
        raw["autonomous"] = {"repo": "demo", "openapi_file": "openapi.yaml",
                             "paths": ["/session"], "account": "owner",
                             "required_headers": ["x-content-type-options"],
                             "max_requests": 1, "min_interval_ms": 200,
                             "include_approved_cases": False}
        self.scope.write_text(json.dumps(raw))
        cfg, _ = load_scope(self.scope)
        mapped = risk_map.build(cfg, "demo", "openapi.yaml")
        risks = {row["id"]: row for row in mapped["api_risks"]}
        self.assertEqual(risks["API1:2023"]["outcome"], "unassessed")
        self.assertEqual(risks["API8:2023"]["outcome"], "planned")
        self.assertEqual(mapped["operation_coverage"]["uncovered"], 3)

    def test_autonomous_evidence_rejects_another_file_with_same_content(self):
        raw = json.loads(self.scope.read_text())
        raw["autonomous"] = {"repo": "demo", "openapi_file": "openapi.yaml",
                             "paths": ["/session"], "account": "owner",
                             "required_headers": ["x-content-type-options"],
                             "max_requests": 1, "min_interval_ms": 200,
                             "include_approved_cases": False}
        self.scope.write_text(json.dumps(raw))
        (self.root / "repo/other.yaml").write_bytes((self.root / "repo/openapi.yaml").read_bytes())
        cfg, signature = load_scope(self.scope)
        planned = risk_map.build(cfg, "demo", "openapi.yaml")
        digest = planned["spec_sha256"]
        report = {"scope_sha256": signature, "checks": [],
                  "policy": jobs.digest(json.dumps([cfg["autonomous"], cfg["dynamic"], digest],
                                             sort_keys=True).encode()),
                  "autonomous_plan": {"spec_sha256": digest, "selected": []}}
        with self.assertRaises(AuditError):
            risk_map.build(cfg, "demo", "other.yaml", report, signature)


if __name__ == "__main__":
    unittest.main()
