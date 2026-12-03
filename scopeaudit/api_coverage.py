"""Offline matrix of approved API fixture cases against an approved OpenAPI file."""
import hashlib
import json
import re

import yaml

from . import dynamic, jobs
from .scope import AuditError, authorized, kind, read_local, redact, require

METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
PARAMETER = re.compile(r"\{[A-Za-z][A-Za-z0-9_]*\}")


class UniqueBaseLoader(yaml.BaseLoader):
    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            require(isinstance(key_node, yaml.ScalarNode), "OpenAPI mapping needs scalar keys.")
            key = self.construct_object(key_node, deep=deep)
            require(key not in result, "Duplicate OpenAPI key requires manual review.")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def same_route(documented, actual):
    left, right = documented.strip("/").split("/"), actual.strip("/").split("/")
    return len(left) == len(right) and all(a == b or PARAMETER.fullmatch(a) or PARAMETER.fullmatch(b)
                                           for a, b in zip(left, right))


def case_operations(case):
    typ = case["type"]
    if typ == "access":
        return [("get", case["path"], [case["owner"], case["other"]])]
    if typ == "anonymous_access":
        return [("get", case["path"], [case["owner"], None])]
    if typ == "sqli":
        return [("post" if case.get("location") == "json" else "get", case["path"], [case["account"]])]
    if typ == "html_reflection":
        return [("get", case["path"], [case["account"]])]
    if typ in {"headers", "cookie_flags"}:
        return [("get", case["path"], [case["account"]])]
    if typ == "manual":
        return [(case["method"].lower(), case["path"], case["accounts"])]
    return [("post", case["write_path"], [case["writer"]]),
            ("get", case["read_path"], [case["viewer"]]),
            ("delete", case["delete_path"], [case["writer"]])]


def coverage(cfg, repo_id, spec_path, report=None):
    authorized(cfg)
    require("dynamic" in cfg, "Add approved API test cases before measuring coverage.")
    require(report is None or (isinstance(report.get("checks"), list) and
            report.get("policy") == jobs.digest(json.dumps(cfg["dynamic"], sort_keys=True).encode())),
            "API job belongs to a different test policy.")
    checks = {check["id"]: check for check in report["checks"]} if report else {}
    case_types = {case["id"]: case["type"] for case in cfg["dynamic"]["cases"]}
    repo = next((item for item in cfg["repos"] if item["id"] == repo_id), None)
    require(repo and "root" in repo and "openapi" in repo["sources"] and
            kind(spec_path) == "openapi", "Select an approved local OpenAPI file.")
    raw = read_local(repo, spec_path)
    try:
        source = raw.decode("utf-8")
        require(not any(isinstance(token, yaml.tokens.AliasToken) for token in yaml.scan(source)),
                "OpenAPI aliases require manual review.")
        doc = yaml.load(source, Loader=UniqueBaseLoader)
    except (UnicodeError, yaml.YAMLError, RecursionError):
        raise AuditError("Invalid OpenAPI document.") from None
    require(isinstance(doc, dict) and isinstance(doc.get("paths"), dict) and
            ("openapi" in doc or "swagger" in doc) and len(doc["paths"]) <= 500,
            "Expected a bounded OpenAPI path map.")
    mapped = []
    approved = [(case["id"], *operation) for case in cfg["dynamic"]["cases"]
                for operation in case_operations(case)]
    for route, entry in doc["paths"].items():
        dynamic.path(route, template=True)
        require(redact(route) == route and isinstance(entry, dict), "Invalid OpenAPI path entry.")
        for method, value in entry.items():
            if method.lower() not in METHODS:
                continue
            require(isinstance(value, dict), "Invalid OpenAPI operation.")
            matches = [(ident, roles) for ident, verb, tested_path, roles in approved
                       if verb == method.lower() and same_route(route, tested_path)]
            matched_ids = sorted({ident for ident, _ in matches})
            observed = {ident: checks[ident]["status"] for ident in matched_ids if ident in checks}
            manual_ids = {ident for ident in matched_ids if case_types[ident] == "manual"}
            if not matched_ids:
                state = "uncovered"
            elif len(manual_ids) == len(matched_ids):
                state = "manual_required"
            elif not observed:
                state = "planned"
            elif any(value == "needs_review" for ident, value in observed.items() if ident not in manual_ids):
                state = "needs_review"
            elif len(observed) < len(matched_ids) or manual_ids:
                state = "partially_tested"
            else:
                state = "tested"
            mapped.append({"method": method.upper(), "path": route,
                           "case_ids": matched_ids,
                           "account_roles": sorted({cfg["dynamic"]["accounts"][account]["role"]
                                                    if account is not None else "anonymous"
                                                    for _, roles in matches for account in roles}),
                           "check_statuses": observed,
                           "evidence_ids": [checks[ident]["evidence_id"] for ident in matched_ids
                                            if ident in checks and checks[ident].get("evidence_id")],
                           "manual_categories": sorted({case["category"] for case in cfg["dynamic"]["cases"]
                                                       if case["id"] in manual_ids}),
                           "status": state})
    mapped.sort(key=lambda row: (row["path"], row["method"]))
    return {"repo": repo_id, "spec": spec_path, "spec_sha256": hashlib.sha256(raw).hexdigest(),
            "origin": cfg["dynamic"]["base_url"], "operations": mapped,
            "total": len(mapped), "planned": sum(row["status"] == "planned" for row in mapped),
            "tested": sum(row["status"] == "tested" for row in mapped),
            "needs_review": sum(row["status"] == "needs_review" for row in mapped),
            "partially_tested": sum(row["status"] == "partially_tested" for row in mapped),
            "manual_required": sum(row["status"] == "manual_required" for row in mapped),
            "uncovered": sum(row["status"] == "uncovered" for row in mapped),
            "note": "Tested means an approved case ran; it does not prove an operation secure. The OpenAPI file does not grant live scope."}
