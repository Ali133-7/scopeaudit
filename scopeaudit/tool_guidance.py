"""Read-only guidance for approved API cases; no third-party tool execution."""
from . import test_catalog
from .scope import require

TOOLS = {
    "human-review": {
        "name": "Application-specific human review", "license": "Not applicable", "mode": "manual",
        "docs": "docs/dynamic-coverage.md",
    },
    "scopeaudit-web": {
        "name": "ScopeAudit web intake", "license": "Project code", "mode": "built-in",
        "docs": "docs/web-methodology.md",
    },
    "scopeaudit-api": {
        "name": "ScopeAudit API", "license": "Project code", "mode": "built-in",
        "docs": "README.md#authorized-fixture-api-tests-in-12",
    },
    "sqlmap": {
        "name": "sqlmap", "license": "GPL-2.0-or-later with upstream exceptions",
        "mode": "operator-run", "docs": "https://github.com/sqlmapproject/sqlmap/wiki/usage",
    },
    "zap": {
        "name": "OWASP ZAP", "license": "Apache-2.0", "mode": "operator-run",
        "docs": "https://www.zaproxy.org/docs/api/",
    },
    "waybackurls": {
        "name": "waybackurls", "license": "No license declared in reviewed upstream repository",
        "mode": "operator-run", "docs": "https://github.com/tomnomnom/waybackurls",
    },
    "kxss": {
        "name": "kxss", "license": "No license declared in reviewed upstream repository",
        "mode": "operator-run", "docs": "https://github.com/tomnomnom/hacks/blob/master/kxss/README.mkd",
    },
    "katana": {
        "name": "Katana", "license": "MIT", "mode": "operator-run",
        "docs": "https://github.com/projectdiscovery/katana",
    },
    "nuclei": {
        "name": "Nuclei", "license": "MIT", "mode": "operator-run",
        "docs": "https://github.com/projectdiscovery/nuclei",
    },
    "nmap": {
        "name": "Nmap", "license": "Nmap Public Source License (NPSL)",
        "mode": "separately-installed, application-bounded",
        "docs": "https://nmap.org/book/man-legal.html",
    },
}

STEPS = {
    "access": [
        ("scopeaudit-api", "Run the two-account fixture case and compare owner and peer status plus fixture visibility."),
        ("zap", "In manual request mode, inspect the same approved object read under each test account; confirm ownership rules and save a redacted response comparison."),
    ],
    "anonymous_access": [
        ("scopeaudit-api", "Compare one owned fixture under the owner account and an unauthenticated request."),
        ("zap", "Review the exact owned-fixture request manually without exposing third-party data."),
    ],
    "sqli": [
        ("scopeaudit-api", "Run the three bounded fixture requests and inspect the Boolean visibility evidence."),
        ("sqlmap", "Only with separate approval for its request volume: capture one approved test request in a private file, select only the declared parameter, use detection level 1 and risk 1, limit to Boolean technique and one thread, and inspect the result without database enumeration or data extraction."),
    ],
    "stored_xss": [
        ("scopeaudit-api", "Create one disposable note, inspect its HTML response, and confirm fixture cleanup."),
        ("zap", "Use manual explore and passive scanning on the approved test page; inspect the stored value in its HTML context. A broader active scan needs its own approval and limits."),
    ],
    "html_reflection": [
        ("scopeaudit-api", "Send one inert markup marker to the declared HTML field and check its output encoding. Raw markup is an injection indicator, not proof of executable XSS."),
        ("zap", "Review the exact reflected context in an approved test browser. Use a separate, bounded active-scan decision if needed."),
    ],
    "headers": [
        ("scopeaudit-api", "Read only the declared path and compare response header names with the operator policy."),
    ],
    "cookie_flags": [
        ("scopeaudit-api", "Read one approved response, inspect only the named session cookie's attributes, and discard its value."),
    ],
    "manual": [
        ("human-review", "Collect application-specific evidence for the declared category; ScopeAudit sends no request."),
    ],
}


def plans(cfg, case_id=None):
    require("dynamic" in cfg, "No approved API cases in this scope.")
    cases = cfg["dynamic"]["cases"]
    if case_id is not None:
        cases = [case for case in cases if case["id"] == case_id]
        require(cases, "Unknown approved API case.")
    result = []
    for case in cases:
        steps = STEPS[case["type"]]
        details = {}
        if case["type"] == "manual":
            review_step, criterion = test_catalog.MANUAL[case["category"]]
            steps = [("human-review", review_step)]
            details = {"review_category": case["category"], "success_criterion": criterion}
        result.append({"case_id": case["id"], "case_type": case["type"],
                       "request_cost": test_catalog.AUTOMATED.get(case["type"], 0),
                       "tools": [{**TOOLS[tool], "id": tool, "step": step} for tool, step in steps],
                       "external_execution": "manual-only",
                       "credential_handling": "Use private test-account storage; omit tokens and response bodies from reports.",
                       **details})
    return result
