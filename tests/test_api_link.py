"""Cross-stage evidence must retain the exact API policy provenance."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scopeaudit import api_link, jobs
from scopeaudit.scope import AuditError


class ApiLink(unittest.TestCase):
    def test_accepts_matching_dynamic_child_and_rejects_other_policy(self):
        cfg = {"dynamic": {"base_url": "https://app.example.test", "cases": []}}
        policy = jobs.digest(json.dumps(cfg["dynamic"], sort_keys=True).encode())
        report = {"scope_sha256": "scope-one", "policy": policy,
                  "scanners": {"api": "1.2.0"}, "checks": []}
        self.assertIs(api_link.validated_report(cfg, "scope-one", report), report)
        for changed in ({**report, "scope_sha256": "scope-two"},
                        {**report, "policy": "wrong"},
                        {**report, "scanners": {"web": "other"}},
                        {**report, "checks": None}):
            with self.assertRaises(AuditError):
                api_link.validated_report(cfg, "scope-one", changed)


if __name__ == "__main__":
    unittest.main()
