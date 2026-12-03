"""Exact DNS/IP binding and bounded TCP diagnosis without external traffic."""
import socket
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scopeaudit import connectivity
from scopeaudit.scope import AuditError


class Connectivity(unittest.TestCase):
    def setUp(self):
        now = datetime.now(timezone.utc)
        self.cfg = {"authorization": {
            "reference": "FIXTURE-CONNECTION",
            "from": (now - timedelta(minutes=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat()},
            "web": {"hosts": ["app.example.test"]},
            "network": {"targets": [{"ip": "192.0.2.8", "ports": [80]}],
                        "max_retries": 1}}

    def test_dns_mismatch_sends_no_tcp_check(self):
        answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.9", 0))]
        with patch("scopeaudit.connectivity.socket.getaddrinfo", return_value=answer), patch(
                "scopeaudit.connectivity.socket.create_connection") as connect:
            result = connectivity.probe(self.cfg, "scope-hash")
        self.assertEqual(result["dns_status"], "mismatch")
        self.assertEqual(result["port_checks"], [])
        connect.assert_not_called()

    def test_timeout_retries_only_within_policy(self):
        answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.8", 0))]
        with patch("scopeaudit.connectivity.socket.getaddrinfo", return_value=answer), patch(
                "scopeaudit.connectivity.socket.create_connection",
                side_effect=socket.timeout), patch("scopeaudit.connectivity.time.sleep") as wait:
            result = connectivity.probe(self.cfg, "scope-hash")
        self.assertEqual(result["dns_status"], "match")
        self.assertEqual(result["port_checks"][0]["status"], "timeout")
        self.assertEqual(result["port_checks"][0]["attempts"], 2)
        wait.assert_called_once_with(0.5)

    def test_open_port_remains_inventory_and_expiry_stops_check(self):
        answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.8", 0))]
        with patch("scopeaudit.connectivity.socket.getaddrinfo", return_value=answer), patch(
                "scopeaudit.connectivity.socket.create_connection", return_value=MagicMock()):
            result = connectivity.probe(self.cfg, "scope-hash")
        self.assertEqual(result["port_checks"][0]["status"], "open")
        self.assertIn("application behavior remains untested", result["summary"])
        self.cfg["authorization"]["until"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        with self.assertRaises(AuditError):
            connectivity.probe(self.cfg, "scope-hash")


if __name__ == "__main__":
    unittest.main()
