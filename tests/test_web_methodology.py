"""Offline archived-URL intake and scope boundary tests."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scopeaudit.scope import AuditError, load_scope
from scopeaudit import web_methodology


class WebMethodology(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        now = datetime.now(timezone.utc)
        self.cfg = {"version": 1, "authorization": {"reference": "WEB-FIXTURE",
                    "from": (now - timedelta(minutes=1)).isoformat(),
                    "until": (now + timedelta(hours=1)).isoformat()},
                    "repos": [], "provider": {"name": "none"},
                    "web": {"hosts": ["app.example.test"], "path_prefixes": ["/api"],
                            "max_urls": 20}}
        self.scope = self.folder / "scope.json"
        self.scope.write_text(json.dumps(self.cfg))
        self.urls = self.folder / "urls.txt"
        self.urls.write_text("\n".join([
            "https://app.example.test/api/items?q=privatevalue&token=secretvalue",
            "https://app.example.test/api/items?token=anothersecret&q=privatevalue",
            "https://app.example.test/api/items/123",
            "https://app.example.test/apix/items?q=x",
            "https://other.example.test/api/items?q=x",
            "javascript:alert(1)",
            "https://app.example.test/api/../admin",
        ]))

    def test_deduplicates_without_query_values_or_out_of_scope_routes(self):
        cfg, _ = load_scope(self.scope)
        result = web_methodology.inventory(cfg, self.urls, "waybackurls")
        self.assertEqual(result["counts"], {"accepted": 2, "duplicate": 1,
                                           "out_of_scope": 2, "invalid": 2})
        self.assertEqual(result["routes"][0]["parameters"], ["q", "token"])
        self.assertEqual(result["routes"][0]["path"], "/api/items")
        self.assertEqual(result["routes"][0]["source"], "waybackurls")
        self.assertNotIn("privatevalue", json.dumps(result))
        self.assertNotIn("secretvalue", json.dumps(result))

    def test_expiry_and_line_limit_stop_intake(self):
        self.cfg["authorization"]["until"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        self.scope.write_text(json.dumps(self.cfg))
        with self.assertRaises(AuditError):
            load_scope(self.scope)
        self.cfg["authorization"]["until"] = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self.cfg["web"]["max_urls"] = 2
        self.scope.write_text(json.dumps(self.cfg))
        cfg, _ = load_scope(self.scope)
        with self.assertRaises(AuditError):
            web_methodology.inventory(cfg, self.urls)

    def test_links_only_matching_approved_fixture_case(self):
        cfg, _ = load_scope(self.scope)
        cfg["dynamic"] = {"base_url": "https://app.example.test",
                          "cases": [{"id": "search", "type": "sqli", "path": "/api/items",
                                     "parameter": "q"},
                                    {"id": "reflect", "type": "html_reflection", "path": "/api/items",
                                     "parameter": "token"},
                                    {"id": "no_param", "type": "html_reflection", "path": "/api/items/123",
                                     "parameter": "q"},
                                    {"id": "other", "type": "access", "path": "/api/other"}]}
        result = web_methodology.inventory(cfg, self.urls)
        self.assertEqual(result["routes"][0]["approved_cases"], ["search", "reflect"])
        self.assertEqual(result["routes"][1]["approved_cases"], [])
        report = {"checks": [{"id": "search", "status": "failed", "evidence_id": "http-test"}],
                  "findings": [{"repo": "dynamic", "path": "api/search", "finding_id": "finding-test"}]}
        linked = web_methodology.inventory(cfg, self.urls, report=report)
        self.assertEqual(linked["routes"][0]["api_checks"], [{"case_id": "search",
            "status": "failed", "evidence_id": "http-test", "finding_id": "finding-test"}])
        with self.assertRaises(AuditError):
            web_methodology.inventory(cfg, self.urls, "unapproved-tool")

    def test_same_route_on_http_does_not_inherit_https_api_check(self):
        cfg, _ = load_scope(self.scope)
        cfg["dynamic"] = {"base_url": "https://app.example.test", "cases": [
            {"id": "search", "type": "sqli", "path": "/api/items", "parameter": "q"}]}
        source = self.folder / "origins.txt"
        source.write_text("\n".join([
            "http://app.example.test/api/items?q=secret",
            "https://app.example.test/api/items?q=secret",
        ]))
        routes = web_methodology.inventory(cfg, source)["routes"]
        self.assertEqual(len(routes), 2)
        self.assertEqual(routes[0]["approved_cases"], [])
        self.assertEqual(routes[1]["approved_cases"], ["search"])


if __name__ == "__main__":
    unittest.main()
