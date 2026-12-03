"""External scanner output remains scoped, bounded and secret-free."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scopeaudit.scope import AuditError, load_scope
from scopeaudit import web_evidence


class WebEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        now = datetime.now(timezone.utc)
        scope = {"version": 1, "authorization": {"reference": "WEB-IMPORT-FIXTURE",
                 "from": (now - timedelta(minutes=1)).isoformat(),
                 "until": (now + timedelta(hours=1)).isoformat()},
                 "repos": [], "provider": {"name": "none"},
                 "web": {"hosts": ["app.example.test"], "path_prefixes": ["/api"],
                         "max_urls": 20}}
        path = self.folder / "scope.json"
        path.write_text(json.dumps(scope))
        self.scope, _ = load_scope(path)

    def test_nuclei_import_filters_scope_and_discards_raw_payloads(self):
        base = {"template-id": "xss-test", "type": "http", "info": {"severity": "high", "tags": ["xss"]},
                "matched-at": "https://app.example.test/api/search?q=secretvalue",
                "request": "Authorization: Bearer hidden-secret", "response": "private body"}
        path = self.folder / "nuclei.jsonl"
        path.write_text("\n".join(json.dumps(item) for item in (
            base, base, {**base, "matched-at": "https://other.example.test/api/search?q=x"},
            {**base, "matched-at": "https://app.example.test/admin?q=x"})))
        rows, counts, digest = web_evidence.observations(self.scope, "nuclei-jsonl", path)
        self.assertEqual(counts, {"accepted": 1, "out_of_scope": 2, "invalid": 0, "duplicate": 1})
        self.assertEqual((rows[0]["tool"], rows[0]["category"], rows[0]["path"]),
                         ("Nuclei", "xss", "/api/search"))
        self.assertEqual(len(digest), 64)
        self.assertNotIn("secretvalue", json.dumps(rows))
        self.assertNotIn("hidden-secret", json.dumps(rows))
        self.assertNotIn("private body", json.dumps(rows))

    def test_zap_instances_keep_rule_and_drop_attack_data(self):
        path = self.folder / "zap.json"
        path.write_text(json.dumps({"site": [{"alerts": [{"pluginid": "40012",
            "alert": "Cross Site Scripting (Reflected)", "riskcode": "3", "confidence": "2",
            "instances": [{"uri": "https://app.example.test/api/search?q=privatevalue",
                           "param": "q", "attack": "private-payload", "evidence": "private-response"},
                          {"uri": "https://outside.example.test/api/search?q=x", "param": "q"}]}]}]}))
        rows, counts, _ = web_evidence.observations(self.scope, "zap-json", path)
        self.assertEqual(counts["accepted"], 1)
        self.assertEqual(counts["out_of_scope"], 1)
        self.assertEqual((rows[0]["rule_id"], rows[0]["parameter"], rows[0]["confidence"]),
                         ("40012", "q", "medium"))
        self.assertNotIn("private-payload", json.dumps(rows))
        self.assertNotIn("private-response", json.dumps(rows))

    def test_malformed_json_and_expired_scope_fail(self):
        path = self.folder / "bad.jsonl"
        path.write_text("{not-json}")
        with self.assertRaises(AuditError):
            web_evidence.observations(self.scope, "nuclei-jsonl", path)
        self.scope["authorization"]["until"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        with self.assertRaises(AuditError):
            web_evidence.observations(self.scope, "nuclei-jsonl", path)

    def test_cross_tool_correlation_and_exports(self):
        from scopeaudit import reports
        with self.assertRaises(AuditError):
            web_evidence.build_report(self.scope, "fixture-scope", [], "fixture-job")
        paths = [("nuclei-jsonl", ROOT / "examples/nuclei-results.jsonl"),
                 ("zap-json", ROOT / "examples/zap-results.json")]
        report = web_evidence.build_report(self.scope, "fixture-scope", paths, "fixture-job")
        group = next(x for x in report["correlations"] if x["category"] == "xss")
        self.assertEqual(len(group["evidence_refs"]), 2)
        self.assertEqual(len(report["findings"]), 3)
        self.assertEqual({x["triage_state"] for x in report["findings"]}, {"needs_review"})
        for fmt in ("md", "json", "sarif"):
            output = reports.render(report, fmt)
            self.assertNotIn("DEMO REQUEST", output)
            self.assertNotIn("DEMO ATTACK", output)
            self.assertNotIn("DEMO EVIDENCE", output)
            if fmt == "sarif":
                self.assertEqual(len(json.loads(output)["runs"][0]["results"]), 3)

    def test_manual_case_has_no_false_web_evidence_link(self):
        from scopeaudit import reports
        self.scope["dynamic"] = {"base_url": "https://app.example.test", "cases": [
            {"id": "human_review", "type": "manual", "path": "/api/items",
             "method": "GET", "category": "dom_xss", "accounts": []}]}
        api_report = {"checks": [{"id": "human_review", "status": "needs_review",
                                  "evidence_id": None}]}
        result = web_evidence.build_report(self.scope, "fixture-scope", [
            ("nuclei-jsonl", ROOT / "examples/nuclei-results.jsonl")], "fixture-job", api_report)
        self.assertTrue(result["correlations"])
        self.assertTrue(all(not row["api_checks"] for row in result["correlations"]))
        for fmt in ("md", "json", "sarif"):
            reports.render(result, fmt)

    def test_correlates_only_same_origin_issue_and_parameter(self):
        self.scope["dynamic"] = {"base_url": "https://app.example.test", "cases": [
            {"id": "reflect_q", "type": "html_reflection", "path": "/api/search", "parameter": "q"},
            {"id": "sql_q", "type": "sqli", "path": "/api/search", "parameter": "q"},
            {"id": "sql_id", "type": "sqli", "path": "/api/search", "parameter": "id"}]}
        lines = [
            {"template-id": "xss-test", "type": "http", "info": {"severity": "high", "tags": ["xss"]},
             "matched-at": "https://app.example.test/api/search?q=private"},
            {"template-id": "sql-test", "type": "http", "info": {"severity": "high", "tags": ["sqli"]},
             "matched-at": "https://app.example.test/api/search?q=private"},
            {"template-id": "xss-test", "type": "http", "info": {"severity": "high", "tags": ["xss"]},
             "matched-at": "http://app.example.test/api/search?q=private"},
        ]
        source = self.folder / "mixed.jsonl"
        source.write_text("\n".join(json.dumps(row) for row in lines))
        api = {"checks": [{"id": case, "status": "failed", "evidence_id": "api-" + case}
                          for case in ("reflect_q", "sql_q", "sql_id")]}
        result = web_evidence.build_report(self.scope, "fixture-scope",
                                           [("nuclei-jsonl", source)], "fixture-job", api)
        self.assertEqual(len(result["findings"]), 3)
        linked = {(g["origin"], g["category"]): [c["case_id"] for c in g["api_checks"]]
                  for g in result["correlations"]}
        self.assertEqual(linked[("https://app.example.test:443", "xss")], ["reflect_q"])
        self.assertEqual(linked[("https://app.example.test:443", "sqli")], ["sql_q"])
        self.assertEqual(linked[("http://app.example.test:80", "xss")], [])
        self.assertNotIn("private", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
