"""Offline methodology map: sample evidence and explicit unassessed risks."""
import json

from . import api_coverage, jobs, reports
from .scope import authorized, require

API = "https://api-security.owasp.org/editions/2023/en/0x11-t10/"
WSTG = "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/"
ASVS = "https://asvs.owasp.org/"

# Risk rows are review prompts, not claims that one case covers a whole category.
# id, name, automated case types, manual categories, specific remaining review.
API_RISKS = (
    ("API1:2023", "Broken Object Level Authorization", ("access",), ("authorization",),
     "Check every object action, role and ownership state using only owned fixtures."),
    ("API2:2023", "Broken Authentication", ("anonymous_access", "cookie_flags"),
     ("authentication", "session_management", "cookie_security"),
     "Review login, recovery, token lifecycle and session invalidation with owned accounts."),
    ("API3:2023", "Broken Object Property Level Authorization", (),
     ("object_property_authorization",),
     "Compare visible and writable object fields across approved roles and states."),
    ("API4:2023", "Unrestricted Resource Consumption", (), ("resource_limits",),
     "Review owner-approved resource limits without load or denial-of-service testing."),
    ("API5:2023", "Broken Function Level Authorization", (),
     ("function_authorization",),
     "Compare sensitive function access across approved low- and high-privilege roles."),
    ("API6:2023", "Unrestricted Access to Sensitive Business Flows", (),
     ("business_logic", "race_conditions"),
     "Document business invariants and controlled state transitions on disposable data."),
    ("API7:2023", "Server Side Request Forgery", (), ("ssrf",),
     "Review URL-fetching sinks with an owner-controlled callback and approved destination."),
    ("API8:2023", "Security Misconfiguration", ("headers", "cookie_flags"),
     ("cors", "cryptography", "error_handling"),
     "Review applicability and values of headers, CORS, transport and deployment settings."),
    ("API9:2023", "Improper Inventory Management", (), ("api_inventory",),
     "Reconcile documented routes and versions with the owner's deployed inventory."),
    ("API10:2023", "Unsafe Consumption of APIs", (), ("third_party",),
     "Trace third-party data into validation, trust and error-handling boundaries."),
)

WSTG_DOMAINS = (
    ("WSTG-INFO", "Information Gathering", (), ("api_inventory",),
     "Reconcile only approved source, OpenAPI and observed routes with the owner."),
    ("WSTG-CONF", "Configuration and Deployment", ("headers", "cookie_flags"),
     ("cors", "cryptography", "cache_behavior"),
     "Review Docker, CI, transport, headers and exposed deployment settings."),
    ("WSTG-IDNT", "Identity Management", (), ("authentication",),
     "Review identity creation, roles and account lifecycle on owned accounts."),
    ("WSTG-ATHN", "Authentication", ("anonymous_access",),
     ("authentication",),
     "Review login, recovery, MFA and alternative authentication paths."),
    ("WSTG-ATHZ", "Authorization", ("access",),
     ("authorization", "object_property_authorization", "function_authorization"),
     "Check object, property and function decisions for every approved role."),
    ("WSTG-SESS", "Session Management", ("cookie_flags",),
     ("session_management", "csrf", "cookie_security"),
     "Review cookie attributes, rotation, logout, expiration and CSRF defenses."),
    ("WSTG-INPV", "Input Validation", ("sqli", "stored_xss", "html_reflection"),
     ("dom_xss", "input_validation", "injection_variants", "file_upload", "redirects", "ssrf"),
     "Trace each authorized input through validation and output contexts; fixture indicators are partial."),
    ("WSTG-ERRH", "Error Handling", (), ("error_handling", "logging"),
     "Review redacted errors and security event handling on owned requests."),
    ("WSTG-CRYP", "Weak Cryptography", (), ("cryptography", "sensitive_data"),
     "Review key storage, TLS trust and cryptographic design in approved code and settings."),
    ("WSTG-BUSL", "Business Logic", (), ("business_logic", "race_conditions", "resource_limits"),
     "Document business invariants and test only disposable approved transitions."),
    ("WSTG-CLNT", "Client-side", ("html_reflection", "stored_xss"),
     ("dom_xss", "cors", "websockets", "sensitive_data"),
     "Inspect browser execution context, storage and origin policy in an isolated test browser."),
)


def build(cfg, repo_id, spec_path, report=None, scope_sha256=None):
    authorized(cfg)
    inventory = api_coverage.coverage(cfg, repo_id, spec_path)
    if report is not None:
        require(scope_sha256 and report.get("scope_sha256") == scope_sha256,
                "Risk-map evidence belongs to another scope version.")
        if report.get("autonomous_plan"):
            require(cfg.get("autonomous") and
                    (cfg["autonomous"]["repo"], cfg["autonomous"]["openapi_file"]) ==
                    (repo_id, spec_path),
                    "Autonomous evidence belongs to another approved OpenAPI file.")
        dynamic_policy = jobs.digest(json.dumps(cfg["dynamic"], sort_keys=True).encode())
        auto_policy = None
        if cfg.get("autonomous"):
            auto_policy = jobs.digest(json.dumps([cfg["autonomous"], cfg["dynamic"],
                                                  inventory["spec_sha256"]], sort_keys=True).encode())
        require(report.get("policy") in {dynamic_policy, auto_policy} and
                isinstance(report.get("checks"), list),
                "Risk-map evidence must be a completed API run under this policy.")
    documented_ids = {ident for row in inventory["operations"] for ident in row["case_ids"]}
    cases = {case["id"]: case for case in cfg["dynamic"]["cases"]
             if case["id"] in documented_ids}
    planned = report.get("autonomous_plan") if report else None
    if planned is None and report is None and cfg.get("autonomous") and (
            cfg["autonomous"]["repo"], cfg["autonomous"]["openapi_file"]) == (repo_id, spec_path):
        from . import autonomous
        planned = autonomous.plan(cfg)
    if planned:
        require(planned.get("spec_sha256") == inventory["spec_sha256"],
                "Risk-map OpenAPI input changed after the API run.")
        selected_ids = {case["id"] for case in planned.get("selected", [])}
        cases = {ident: case for ident, case in cases.items() if ident in selected_ids}
        approved_get = {row["path"] for row in inventory["operations"] if row["method"] == "GET"}
        for case in planned.get("selected", []):
            if case.get("type") == "headers" and case.get("path") in approved_get:
                cases[case["id"]] = case
    checks = {check["id"]: check for check in report["checks"]
              if check.get("id") in cases} if report else {}
    operation_states = []
    for row in inventory["operations"]:
        ids = set(row["case_ids"]) & set(cases)
        if planned and row["method"] == "GET":
            ids.update(case["id"] for case in planned.get("selected", [])
                       if case.get("type") == "headers" and case.get("path") == row["path"])
        manual = {ident for ident in ids if cases[ident]["type"] == "manual"}
        observed = {ident: checks[ident]["status"] for ident in ids if ident in checks}
        if not ids:
            state = "uncovered"
        elif len(manual) == len(ids):
            state = "manual_required"
        elif not observed:
            state = "planned"
        elif any(value == "needs_review" for ident, value in observed.items() if ident not in manual):
            state = "needs_review"
        elif len(observed) < len(ids) or manual:
            state = "partially_tested"
        else:
            state = "tested"
        operation_states.append(state)

    def rows(catalog, source):
        result = []
        for ident, name, automated, manual, step in catalog:
            selected = [case for case in cases.values()
                        if case["type"] in automated or
                        case["type"] == "manual" and case.get("category") in manual]
            observed = [checks[case["id"]] for case in selected if case["id"] in checks]
            actual = [check for check in observed if check.get("evidence_id")]
            if any(check["status"] == "failed" for check in actual):
                outcome = "lead"
            elif any(check["status"] == "needs_review" for check in actual):
                outcome = "inconclusive"
            elif any(check["status"] == "passed" for check in actual):
                outcome = "sample_passed"
            elif any(case["type"] != "manual" for case in selected):
                outcome = "planned"
            elif selected:
                outcome = "manual_required"
            else:
                outcome = "unassessed"
            result.append({"id": ident, "name": name, "outcome": outcome,
                           "case_ids": sorted(case["id"] for case in selected),
                           "evidence_refs": sorted({check["evidence_id"] for check in actual}),
                           "manual_required": any(case["type"] == "manual" for case in selected),
                           "review_step": step, "reference": source})
        return result

    api = rows(API_RISKS, API)
    wstg = rows(WSTG_DOMAINS, WSTG)
    return {"version": "api-top-10-2023+wstg-v4.2", "repo": repo_id,
            "spec": spec_path, "spec_sha256": inventory["spec_sha256"],
            "operation_coverage": {"total": len(operation_states), **{
                status: operation_states.count(status) for status in
                ("planned", "tested", "partially_tested", "needs_review", "manual_required", "uncovered")}},
            "api_risks": api, "wstg_domains": wstg,
            "references": {"api_top_10_2023": API, "wstg_v4_2": WSTG,
                           "asvs_5_0_0": ASVS},
            "note": "Outcomes describe declared cases and sample evidence only. A passed sample does not verify a whole risk category, operation, role, parameter or application."}


def markdown(result):
    lines = ["# ScopeAudit methodology map", "", reports.md(result["note"]), "",
             "OpenAPI: " + reports.md(result["repo"] + "/" + result["spec"]) + " · " +
             str(result["operation_coverage"]["total"]) + " documented operations", ""]
    for title, key in (("OWASP API Top 10 (2023)", "api_risks"),
                       ("OWASP WSTG domains (v4.2)", "wstg_domains")):
        lines += ["## " + title, "", "| ID | Area | Sample outcome | Cases | Evidence | Next review |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for row in result[key]:
            lines.append("| " + reports.md(row["id"]) + " | " + reports.md(row["name"]) +
                         " | " + reports.md(row["outcome"]) + " | " +
                         reports.md(", ".join(row["case_ids"])) + " | " +
                         reports.md(", ".join(row["evidence_refs"])) + " | " +
                         reports.md(row["review_step"]) + " |")
        lines.append("")
    lines += ["## References", "", "- [OWASP API Top 10 (2023)](" + API + ")",
              "- [OWASP WSTG v4.2](" + WSTG + ")",
              "- [OWASP ASVS 5.0.0](" + ASVS + ")", ""]
    return "\n".join(lines)
