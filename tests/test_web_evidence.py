"""External scanner output remains scoped, bounded and secret-free."""
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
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

    def test_sqlmap_summary_rejects_negatives_and_preserves_input_location(self):
        path = self.folder / "summary.csv"
        url = "https://app.example.test/api/items?id=secretvalue"
        path.write_text("\n".join([",".join(web_evidence.CSV_FIELDS),
            f"{url},GET,id,BE,", f"{url},POST,id,B,", f"{url},GET,id,BE,",
            f"{url},GET,id,B,false positive", f"{url},GET,id,,",
            "https://other.example.test/api/items,GET,id,B,"]))
        rows, counts, _ = web_evidence.observations(self.scope, "sqlmap-csv", path)
        self.assertEqual(counts, {"accepted": 2, "out_of_scope": 1, "invalid": 2, "duplicate": 1})
        self.assertEqual({r["rule_id"] for r in rows}, {"reported-injection-get", "reported-injection-post"})
        self.assertNotIn("secretvalue", json.dumps(rows))
        path.write_text("unexpected,columns\n")
        with self.assertRaisesRegex(AuditError, "summary CSV"):
            web_evidence.observations(self.scope, "sqlmap-csv", path)

    def test_workflow_uses_installed_passive_nuclei_and_sqlmap_summary(self):
        from scopeaudit import jobs, reports, workflow
        if not (Path(os.environ.get("SCOPEAUDIT_TOOLS", ROOT / ".tools")) / "nuclei").is_file():
            self.skipTest("Optional Nuclei binary is not installed")
        scope = self.folder / "scope.json"
        cfg = json.loads(scope.read_text())
        cfg["workflow"] = {"target": "app.example.test", "stages": ["web_import"], "online_research": False}
        scope.write_text(json.dumps(cfg))
        url = "https://app.example.test/api/page"
        har = self.folder / "saved.har"
        har.write_text(json.dumps({"log": {"entries": [
            {"request": {"url": url}, "response": {"status": 200, "headers": headers}}
            for headers in ([], [{"name": "X-Content-Type-Options", "value": "nosniff"}])]}}))
        csv_path = self.folder / "summary.csv"
        csv_path.write_text(",".join(web_evidence.CSV_FIELDS) + "\n" + url + "?q=private,GET,q,B,\n")
        state = self.folder / "state"
        db = jobs.database(state)
        self.addCleanup(db.close)
        jid = workflow.run(db, state, scope, sqlmap=csv_path, header_har=har)
        report = jobs.report_for(db, jid)
        self.assertEqual(report["requests"], 0)
        self.assertEqual(len(report["findings"]), 2)
        counts = report["source_counts"]["stage_inputs"]["web_import"]["nuclei-har"]
        self.assertEqual((counts["headers_missing"], counts["headers_present"]), (1, 1))
        for fmt in ("json", "md", "sarif"):
            self.assertNotIn("private", reports.render(report, fmt))

    def test_har_runs_only_on_sanitized_headers_and_requires_complete_results(self):
        path = self.folder / "saved.har"
        def entry(host, code, headers):
            return {"request": {"url": "https://" + host + "/api/page?id=secretvalue"},
                    "response": {"status": code, "headers": headers, "content": {"text": "secretvalue"}}}
        cookie = {"name": "Set-Cookie", "value": "secretvalue"}
        present = {"name": "X-Content-Type-Options", "value": "secretvalue"}
        entries = [entry("app.example.test", 200, [cookie]), entry("app.example.test", 200, [present]),
                   entry("outside.example.test", 200, []), entry("app.example.test", 304, [])]
        path.write_text(json.dumps({"log": {"entries": entries}}))

        def offline(tool, args, cwd, env):
            self.assertEqual(tool, "nuclei")
            self.assertIn("-passive", args)
            files = sorted((cwd / "captures").glob("*.txt"))
            self.assertEqual(len(files), 2)
            events = []
            for source in files:
                snapshot = source.read_text()
                self.assertNotIn("secretvalue", snapshot)
                self.assertNotIn("Cookie", snapshot)
                events.append(json.dumps({"matched-at": str(source), "matcher-status": True,
                    "template-id": "scopeaudit-content-type-options",
                    "matcher-name": "present" if "X-Content-Type-Options:" in snapshot else "missing"}))
            return SimpleNamespace(returncode=0, stdout="\n".join(events).encode())

        with patch("scopeaudit.header_capture.native.command", side_effect=offline):
            rows, counts, _ = web_evidence.observations(self.scope, "nuclei-har", path)
        self.assertEqual((counts["headers_present"], counts["headers_missing"], counts["out_of_scope"],
                          counts["ineligible_status"]), (1, 1, 1, 1))
        self.assertEqual(len(rows), 1)
        self.assertNotIn("secretvalue", json.dumps(rows))
        with patch("scopeaudit.header_capture.native.command", return_value=SimpleNamespace(returncode=0, stdout=b"")):
            with self.assertRaisesRegex(AuditError, "classify every"):
                web_evidence.observations(self.scope, "nuclei-har", path)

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
