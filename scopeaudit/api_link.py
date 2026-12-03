"""Validate API evidence before another stage may cite its checks."""
import json

from . import api_coverage, jobs
from .scope import require


def validated_report(cfg, signature, report):
    require("dynamic" in cfg and isinstance(report, dict) and
            report.get("scope_sha256") == signature and
            isinstance(report.get("checks"), list) and
            isinstance(report.get("scanners"), dict) and
            "api" in report["scanners"],
            "Attach a completed API child report from this scope.")
    if report.get("autonomous_plan"):
        policy = cfg.get("autonomous")
        require(policy, "Autonomous API policy is absent from this scope.")
        current = api_coverage.coverage(cfg, policy["repo"], policy["openapi_file"])
        require(report["autonomous_plan"].get("spec_sha256") == current["spec_sha256"],
                "Approved OpenAPI document changed after the API review.")
        expected = jobs.digest(json.dumps([policy, cfg["dynamic"], current["spec_sha256"]],
                                          sort_keys=True).encode())
    else:
        expected = jobs.digest(json.dumps(cfg["dynamic"], sort_keys=True).encode())
    require(report.get("policy") == expected,
            "API evidence belongs to another test policy.")
    return report
