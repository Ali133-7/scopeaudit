"""Exact TCP scope, hostile XML, public-CPE candidate and local scanner tests."""
import json
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scopeaudit import jobs, network_inventory, reports, service_advisories
from scopeaudit.scope import AuditError, load_scope


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


class FixtureServer(ThreadingHTTPServer):
    def handle_error(self, *_):
        # Nmap can disconnect a version probe before the HTTP handler reads it.
        pass


class NetworkInventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.server = FixtureServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        now = datetime.now(timezone.utc)
        self.port = self.server.server_port
        self.cfg = {"version": 1, "authorization": {
            "reference": "LOCAL-SERVICE-FIXTURE",
            "from": (now - timedelta(minutes=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat()},
            "repos": [], "provider": {"name": "none"},
            "network": {"targets": [{"ip": "127.0.0.1", "ports": [self.port]}],
                        "methods": ["connect", "version"],
                        "max_rate": 5, "scan_delay_ms": 200,
                        "host_timeout_seconds": 30, "max_retries": 0},
            "limits": {"job_seconds": 100, "task_seconds": 80, "retries": 0}}
        self.scope = self.root / "scope.json"
        self.scope.write_text(json.dumps(self.cfg))
        self.state = self.root / "state"
        self.db = jobs.database(self.state)
        self.addCleanup(self.db.close)

    def xml(self, ip="127.0.0.1", state="open", extra=""):
        return (f'<nmaprun scanner="nmap"><host><address addr="{ip}" addrtype="ipv4"/>'
                f'<ports><port protocol="tcp" portid="{self.port}"><state state="{state}"/>'
                '<service name="http" product="Apache httpd" version="2.4.49">'
                '<cpe>cpe:/a:apache:http_server:2.4.49</cpe></service>'
                f'{extra}</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>').encode()

    def test_scope_and_plan_reject_expansion(self):
        cfg, _ = load_scope(self.scope)
        planned = network_inventory.plan(cfg)
        self.assertEqual(planned["targets"][0]["ports"], [self.port])
        self.assertEqual(planned["methods"], ["connect", "version"])
        for address in ("127.0.0.0/8", "localhost", "0.0.0.0"):
            self.cfg["network"]["targets"][0]["ip"] = address
            self.scope.write_text(json.dumps(self.cfg))
            with self.assertRaises(AuditError):
                load_scope(self.scope)

    def test_import_filters_outside_and_ignores_script_text(self):
        script = '<script id="unsafe" output="private-scan-token"/>'
        data = self.xml(extra=script).replace(b"</nmaprun>",
            self.xml(ip="203.0.113.1").replace(b'<nmaprun scanner="nmap">', b'').replace(
                b'</nmaprun>', b'') + b'</nmaprun>')
        xml = self.root / "input.xml"
        xml.write_bytes(data)
        jid = network_inventory.import_run(self.db, self.state, self.scope, xml, fixture=True)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(len(report["network_services"]), 1)
        self.assertEqual(report["network_services"][0]["port"], self.port)
        self.assertEqual(len(report["inventory"]["skipped"]), 1)
        self.assertNotIn("private-scan-token", json.dumps(report))
        self.assertEqual(len(report["findings"]), 0)
        self.assertIn("TCP service inventory", reports.render(report, "md"))
        self.assertIn("Synthetic fixture input", reports.render(report, "md"))

    def test_malformed_xml_and_unauthorized_port_rejected(self):
        cfg, _ = load_scope(self.scope)
        with self.assertRaisesRegex(AuditError, "entities"):
            network_inventory.parse_xml(b'<!DOCTYPE nmaprun [<!ENTITY x "bad">]>' + self.xml(),
                                        cfg["network"])
        with self.assertRaisesRegex(AuditError, "incomplete"):
            network_inventory.parse_xml(self.xml().replace(
                b'<runstats><finished exit="success"/></runstats>', b''), cfg["network"])
        bad = self.xml().replace(str(self.port).encode(), b"1")
        services, skipped, _ = network_inventory.parse_xml(bad, cfg["network"])
        self.assertEqual(services, [])
        self.assertEqual(skipped[0]["reason"], "Port or protocol outside exact TCP allowlist.")

    def test_public_advisory_candidate_and_no_match(self):
        xml = self.root / "input.xml"
        xml.write_bytes(self.xml())
        source = network_inventory.import_run(self.db, self.state, self.scope, xml)
        public = {"totalResults": 1, "vulnerabilities": [{"cve": {
            "id": "CVE-2021-41773", "published": "2021-10-05T00:00:00",
            "lastModified": "2021-10-05T00:00:00",
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}}]}
        with patch("scopeaudit.network.request", return_value=public):
            jid = service_advisories.run(self.db, self.state, source, online=True)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["rule"], "NVD-CVE-2021-41773")
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(finding["triage_state"], "needs_review")
        self.assertEqual(finding["verification_plan"]["template_id"], "manual.service.review")
        self.assertEqual(len(finding["evidence"]), 2)
        self.assertTrue(report["research_complete"])
        for fmt in ("md", "json", "sarif"):
            self.assertIn("CVE-2021-41773", reports.render(report, fmt))
        cached = service_advisories.run(self.db, self.state, source)
        self.assertEqual(len(jobs.report_for(self.db, cached)["findings"]), 1)
        public["totalResults"] = 0
        public["vulnerabilities"] = []
        with patch("scopeaudit.network.request", return_value=public):
            clean = service_advisories.run(self.db, self.state, source, online=True)
        self.assertEqual(len(jobs.report_for(self.db, clean)["findings"]), 0)

    def test_public_query_excludes_private_target_and_rejects_cache_tampering(self):
        cpe = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        with patch("scopeaudit.network.request", return_value={"totalResults": 0,
                                                                  "vulnerabilities": []}) as request:
            result = service_advisories.fetch(cpe)
        url = request.call_args.args[0]
        self.assertIn("isVulnerable", url)
        self.assertNotIn("127.0.0.1", url)
        self.assertNotIn("LOCAL-SERVICE-FIXTURE", url)
        self.assertEqual(result["total_results"], 0)
        with self.assertRaisesRegex(AuditError, "invalid candidate"):
            service_advisories._valid_record({"cpe": cpe, "retrieved": result["retrieved"],
                "total_results": 1, "matches": [{"id": "not-a-cve", "nvd_severity": "high"}]}, cpe)

    def test_missing_version_needs_review_without_public_lookup(self):
        self.assertIsNone(service_advisories.cpe23("cpe:/a:apache:http_server"))
        self.assertEqual(service_advisories.cpe23("cpe:/a:apache:http_server:2.4.49"),
                         "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        xml = self.root / "input.xml"
        xml.write_bytes(self.xml().replace(b"<cpe>cpe:/a:apache:http_server:2.4.49</cpe>", b""))
        source = network_inventory.import_run(self.db, self.state, self.scope, xml)
        with patch("scopeaudit.network.request", side_effect=AssertionError("No NVD call expected")):
            jid = service_advisories.run(self.db, self.state, source, online=True)
        report = jobs.report_for(self.db, jid)
        self.assertEqual(report["findings"], [])
        self.assertFalse(report["research_complete"])
        self.assertTrue(any("No exact versioned CPE" in x["reason"] for x in report["inventory"]["skipped"]))

    def test_real_loopback_scan_when_nmap_is_installed(self):
        try:
            network_inventory.binary()
        except AuditError:
            self.skipTest("Pinned Nmap is not installed on this runner")
        jid = network_inventory.run(self.db, self.state, self.scope)
        report = jobs.report_for(self.db, jid)
        open_ports = [x for x in report["network_services"] if x["state"] == "open"]
        self.assertEqual(len(open_ports), 1)
        self.assertEqual(open_ports[0]["port"], self.port)
        self.assertEqual(open_ports[0]["method"], "version-light")
        self.assertEqual(report["findings"], [])
        self.assertTrue(any(x["type"] == "web_review" and x["status"] == "needs_web_scope"
                            for x in report["next_checks"]))

    def test_resume_keeps_completed_target_checkpoint(self):
        self.cfg["network"]["targets"].append({"ip": "127.0.0.2", "ports": [self.port]})
        self.scope.write_text(json.dumps(self.cfg))
        completed = {"services": [], "skipped": [], "sha256": "a" * 64}
        with patch("scopeaudit.jobs.bounded", side_effect=[completed, jobs.Paused("operator stop")]):
            with self.assertRaises(jobs.Paused):
                network_inventory.run(self.db, self.state, self.scope)
        jid = self.db.execute("SELECT id FROM jobs ORDER BY rowid DESC LIMIT 1").fetchone()[0]
        self.assertEqual(jobs.job(self.db, jid)["status"], "paused")
        self.assertEqual(self.db.execute("SELECT count(result) FROM tasks WHERE job=?", (jid,)).fetchone()[0], 1)
        with patch("scopeaudit.jobs.bounded", return_value=completed) as worker:
            network_inventory.run(self.db, self.state, self.scope, jid=jid, resume=True)
        self.assertEqual(worker.call_count, 1)
        self.assertEqual(jobs.job(self.db, jid)["status"], "completed")
        self.assertEqual(len(jobs.report_for(self.db, jid)["inventory"]["scanned"]), 2)


if __name__ == "__main__":
    unittest.main()
