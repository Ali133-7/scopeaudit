"""Canonical finding identity, safe rendering and versioned exports."""
import hashlib
import html
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from . import evidence
from pathlib import Path
from urllib.parse import quote

from .scope import redact, require

RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def normalized(records):
    merged = {}
    columns = defaultdict(set)
    for f in records:
        if f.get("column"):
            columns[(f["repo"],f["path"],f["rule"],f["line"])].add(f["column"])
    for f in records:
        site = (f["repo"],f["path"],f["rule"],f["line"])
        distinct = f.get("column") if len(columns[site]) > 1 else None
        identity = (f["repo"], f["path"], f["rule"], f["detail"], f["line"] or 0, f.get("locator"), distinct)
        if identity not in merged:
            merged[identity] = f.copy()
        else:
            prev = merged[identity]
            if f.get("anchor") and not prev.get("anchor"):
                for k in ("permission_path","_masked","locator","installed","package","advisory"):
                    if k in f:
                        prev[k] = f[k]
            prev["tools"] = sorted(set(prev["tools"] + f["tools"]))
            for field in ("severity", "confidence"):
                prev[field] = min((prev[field], f[field]), key=RANK.get)
            prev["model"] = prev["model"] or f["model"]
            prev["anchor"] = prev.get("anchor") or f.get("anchor")
            prev.setdefault("evidence", []).extend(v for v in f.get("evidence", []) if v not in prev["evidence"])
            prev.setdefault("references", []).extend(v for v in f.get("references", []) if v not in prev["references"])
    counts = Counter((f["repo"], f["path"], f["rule"], f["detail"], f.get("anchor")) for f in merged.values())
    for f in merged.values():
        identity = (f["repo"], f["path"], f["rule"], f["detail"], f.get("anchor"))
        f["match_confidence"] = "structural" if f.get("anchor") and counts[identity] == 1 else "ambiguous"
        extra = [] if f["match_confidence"] == "structural" else [f["line"], [e["id"] for e in f.get("evidence", [])]]
        f["finding_id"] = f["fingerprint"] = evidence.key(*identity, *extra)
        f["verification_plan"] = evidence.verification_plan(f)
        f["triage_state"] = "needs_review"
    return sorted(merged.values(), key=lambda f: (RANK[f["severity"]], RANK[f["confidence"]],
                                                   f["repo"], f["path"], f["line"] or 0, f["rule"]))


def sarif(report):
    results = []
    for f in report["findings"]:
        loc = {"artifactLocation": {"uri": quote(f["repo"] + "/" + f["path"])}}
        if f["line"]:
            loc["region"] = {"startLine": f["line"]}
        results.append({"ruleId": f["rule"], "level": {"high": "error", "critical": "error", "medium": "warning"}.get(f["severity"], "note"),
                        "message": {"text": f["reason"] + " " + f["fix"]},
                        "locations": [{"physicalLocation": loc}],
                        "partialFingerprints": {"scopeaudit/v1": f["fingerprint"]},
                        "properties": {k: f[k] for k in ("tools", "severity", "confidence", "asvs", "fix", "model", "detail")}})
        result = results[-1]
        for k in ("finding_id","evidence","references","verification_plan","verification","triage_state","triage_note","match_confidence"):
            if k in f:
                result["properties"][k] = f[k]
        flows = [seq for obs in f.get("evidence", []) for seq in obs.get("flows", [])]
        if flows:
            result["codeFlows"] = [{"threadFlows": [{"locations": [{"location": {"physicalLocation": {
                "artifactLocation": {"uri": quote(f["repo"] + "/" + point["file"])},
                **({"region": {"startLine": point["line"]}} if point["line"] else {})}}} for point in seq]}]} for seq in flows]
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "ScopeAudit", "semanticVersion": report["version"]}},
                      "properties": {k: v for k, v in report.items() if k != "findings"}, "results": results}]}


def md(value):
    return re.sub(r"([\\\x60*_\[\]#!|()>~])", r"\\\1", html.escape(str(value))).replace("\n", " ")


def render(report, fmt):
    if fmt in {"json", "sarif"}:
        return json.dumps(report if fmt == "json" else sarif(report), indent=2, ensure_ascii=False) + "\n"
    finding_count = len(report["findings"])
    file_count = report["files"]
    unit = ("input" if report.get("workflow_plan") or report.get("discovery_plan") else
            "target" if "network_services" in report else "file")
    lines = ["# ScopeAudit review", "", f"Job **{report['job']}** · {finding_count} finding{'s' if finding_count != 1 else ''} · {file_count} {unit}{'s' if file_count != 1 else ''}",
             "", "Authorization " + md(report["authorization"]) + " · Completed " + md(report["finished"]), ""]
    if report.get("workflow_plan"):
        lines.extend(["## Approved workflow", "", "Exact target: " + md(report["workflow_plan"]["target"]), ""])
        if "http_request_ceiling" in report["workflow_plan"]:
            lines.extend(["Planned HTTP request ceiling: " +
                          md(report["workflow_plan"]["http_request_ceiling"]), ""])
        for stage in report["workflow_stages"]:
            lines.append("- " + md(stage["id"] + " · " + stage["tool"] + " · " +
                                     stage["status"] + " · job " + (stage["job"] or "none") +
                                     (" · " + str(stage["findings"]) + " findings" if "findings" in stage else "")))
            if stage.get("reason"):
                lines.append("  - " + md(stage["reason"]))
        lines.append("")
        if report.get("workflow_links"):
            lines.extend(["## Related observations", "",
                          "Links share an approved route; they do not prove the same vulnerability.", ""])
            for link in report["workflow_links"]:
                lines.append("- " + md(link["route"] + " · " +
                                         ", ".join(link["finding_ids"])))
            lines.append("")
    if report.get("discovery_plan") or report.get("discovered_routes"):
        lines.extend(["## Scoped link discovery", "",
                      "Only declared seed paths were fetched. Linked routes were treated as data.", ""])
        for row in report.get("discovered_routes", []):
            lines.append("- Approved: " + md(row["host"] + row["path"]) +
                         " · query names " + md(", ".join(row.get("parameters", [])) or "none") +
                         " · from " + md(row["source_seed"]))
        for row in report.get("discovery_candidates", []):
            lines.append("- Needs path approval: " + md(row["host"] + row["path"]))
        lines.append("")
    if report.get("checks"):
        lines.extend(["## Web and API check results", ""])
        for check in report["checks"]:
            lines.append("- " + md(check["id"]) + " · " + md(check["status"]) +
                         " · " + md(check["reason"]) +
                         (" · " + md(check["evidence_id"]) if check.get("evidence_id") else ""))
            lines.append("  - Observed: " + md(json.dumps(check["facts"], sort_keys=True)))
        lines.append("")
    if report.get("autonomous_plan"):
        planned = report["autonomous_plan"]
        lines.extend(["## Autonomous selection", "",
                      "Approved requests: " + md(planned["request_cost"]) +
                      " / " + md(planned["max_requests"]) +
                      " · Minimum interval: " + md(planned["min_interval_ms"]) + " ms", ""])
        for case in planned["selected"]:
            count = case["requests"]
            lines.append("- " + md(case["id"] + " · " + case["type"] + " · " +
                                     case["path"] + " · " + str(count) +
                                     (" request" if count == 1 else " requests")))
        lines.append("")
    if report.get("risk_map"):
        mapped = report["risk_map"]
        lines.extend(["## Methodology coverage and gaps", "", md(mapped["note"]), "",
                      "OpenAPI operations: " + md(mapped["operation_coverage"]["total"]), ""])
        for row in mapped["api_risks"]:
            lines.append("- " + md(row["id"] + " · " + row["name"] + " · " + row["outcome"]))
            lines.append("  - " + md(row["review_step"]))
            if row["evidence_refs"]:
                lines.append("  - Evidence: " + md(", ".join(row["evidence_refs"])))
        lines.append("")
    if report.get("web_plan"):
        planned = report["web_plan"]
        lines.extend(["## Approved live web review", "",
                      "Requests: " + md(planned["request_cost"]) + " / " +
                      md(planned["max_requests"]) + " · Minimum interval: " +
                      md(planned["min_interval_ms"]) + " ms", ""])
        for route in planned["selected"]:
            count = route["request_cost"]
            lines.append("- " + md(route["host"] + route["path"] + " · " +
                                     str(count) + (" planned request" if count == 1 else " planned requests")))
        lines.append("")
    if "network_services" in report:
        lines.extend(["## TCP service inventory", "",
                      "Open services and version strings are observations, not confirmed vulnerabilities.", ""])
        if report.get("synthetic_input"):
            lines.extend(["**Synthetic fixture input:** service versions below were not observed on a live target.", ""])
        for service in report["network_services"]:
            label = service["ip"] + ":" + str(service["port"]) + "/tcp · " + service["state"]
            if service.get("service"):
                label += " · " + service["service"]
            if service.get("product"):
                label += " · " + service["product"]
            if service.get("version"):
                label += " " + service["version"]
            lines.append("- " + md(label) + " · " + md(service["evidence_id"]))
            if service.get("cpes"):
                lines.append("  - CPE: " + md(", ".join(service["cpes"])))
        lines.append("")
        if report.get("next_checks"):
            lines.extend(["## Suggested next checks", ""])
            for item in report["next_checks"]:
                lines.append("- " + md(item["path"] + " · " + item["type"] +
                                         " · " + item["status"] + " · " + item["reason"]))
            lines.append("")
    if report.get("source_counts"):
        coverage_title = ("Network inventory coverage" if "network_services" in report else
                          "URL inventory coverage" if report.get("web_plan") else "External result coverage")
        lines.extend(["## " + coverage_title, "",
                      md(json.dumps(report["source_counts"], sort_keys=True)), ""])
    if report.get("correlations"):
        lines.extend(["## Correlated web observations", ""])
        for group in report["correlations"]:
            lines.append("- " + md(group.get("origin", group["host"]) + group["path"]) + " · " +
                         md(group["category"]) + " · " + md(group.get("parameter") or "path") +
                         " · " + md(group["status"]) + " · " +
                         md(", ".join(group["evidence_refs"])))
            for check in group.get("api_checks", []):
                lines.append("  - API case " + md(check["case_id"] + " · " +
                             check["status"] + " · " + check["evidence_id"]))
        lines.append("")
    for label, items in report.get("inventory", {}).items():
        if not items and (report.get("checks") or "network_services" in report):
            continue
        heading = ("Reviewed inputs" if label == "scanned" else "Skipped inputs") if report.get("workflow_plan") else (
                   "Skipped operations" if label == "skipped" and report.get("autonomous_plan") else
                   "Skipped routes or parameters" if label == "skipped" and report.get("web_plan") else
                   "Reviewed input" if label == "scanned" and report.get("web_plan") else
                   "Scanned targets" if label == "scanned" and "network_services" in report and
                   report.get("scanners", {}).get("nmap") != "operator-supplied XML" else
                   "Reviewed input" if label == "scanned" and "network_services" in report else
                   "Skipped service records" if label == "skipped" and "network_services" in report else
                   f"{label.capitalize()} files")
        lines.extend(["## " + heading, ""])
        lines.extend("- " + md((x.get("method", "") + " " if x.get("method") else "") +
                         x["repo"] + "/" + x["path"].lstrip("/")) + " · " +
                         md(x.get("reason") or x.get("sha256", "")) for x in items)
        lines.append("")
    if report["notes"]:
        lines.extend(["## Coverage notes", ""] + ["- " + md(x) for x in report["notes"]] + [""])
    for f in report["findings"]:
        location = f["repo"] + "/" + f["path"] + (f":{f['line']}" if f["line"] else "")
        lines += [f"## {md(f['rule'])} · {md(location)}", "",
                  f"**{f['severity'].upper()}** · {f['confidence']} confidence · " + md(", ".join(f["tools"])),
                  "", md(f["reason"]), "", "**Suggested fix** " + md(f["fix"])]
        if f["detail"]:
            lines += ["", "**Evidence ID** " + md(f["detail"])]
        if f["asvs"]:
            lines += ["", "**Related ASVS** " + md(", ".join(f["asvs"]))]
        for obs in f.get("evidence", []):
            lines.extend(["", "**Evidence** " + md(obs["id"] + " · " + obs["tool"] + "/" + obs["rule_id"])])
            if f["repo"] == "network" and obs.get("facts"):
                lines.append("  - Observed: " + md(json.dumps(obs["facts"], sort_keys=True)))
            for flow in obs.get("flows", []):
                lines.extend(["", "Analysis path " + md(" → ".join(x["file"] + ":" + str(x["line"]) for x in flow))])
        for ref in f.get("references", []):
            lines.extend(["", "[" + md(ref["id"] + " · " + ref["source"]) + "](" + ref["url"] + ")"])
        if "verification_plan" in f:
            plan = f["verification_plan"]
            lines.extend(["", "**Verification** " + md(plan["template_id"] + " · " + plan["check"] + " " + plan["success_criterion"])])
        if "verification" in f:
            v = f["verification"]
            lines.extend(["", "**" + v["status"] + "** " + md(v["reason"]), "", "Fixed snapshot " + md(v.get("snapshot_sha256") or "unavailable"),
                          " · " + md(v["evidence_id"])])
        if "triage_note" in f:
            lines.extend(["", "**Triage** " + md(f["triage_state"] + " · " + f["triage_note"])])
        if f["model"]:
            m = f["model"]
            lines += ["", "**Model interpretation** " + md(m["provider"] + "/" + m["model"])]
            if "analysis" in m:
                a = m["analysis"]
                for field in ("assessment","suggested_fix"):
                    lines += ["", md(a[field]["text"]) + " (" + md(", ".join(a[field]["evidence_refs"])) + ")"]
                if a["missing_context"]:
                    lines += ["", "**Missing context** " + md(" ".join(a["missing_context"]))]
            else:
                lines += ["", md(m["text"])]
        lines.append("")
    return "\n".join(lines) + "\n"


def save(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False) as fp:
        tmp = fp.name
        try:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        except BaseException:
            os.unlink(tmp)
            raise
    os.replace(tmp, path)


def compare(old, new):
    require(old["policy"] == new["policy"], "Different source or scanner policies. Compare runs with matching coverage.")
    grouped = []
    for r in (old, new):
        groups = defaultdict(list)
        for f in r["findings"]:
            groups[(f["repo"], f["path"], f["rule"], f["detail"])].append(f)
        grouped.append(groups)
    a, b = grouped
    result = {"before": old["job"], "after": new["job"], "new": [], "resolved": [], "needs_review": [], "unchanged": 0}
    for group in sorted(a.keys() | b.keys()):
        previous, current = a[group], b[group]
        confident = {f["fingerprint"] for f in previous if f.get("match_confidence") == "structural"}
        shared = {f["fingerprint"] for f in current if f.get("match_confidence") == "structural"} & confident
        result["unchanged"] += len(shared)
        missing = [f for f in previous if f["fingerprint"] not in shared]
        added = [f for f in current if f["fingerprint"] not in shared]
        for f in missing:
            incomplete = any(n.startswith(f["repo"] + "/" + f["path"] + " — ") and
                             ("excluded" in n or "no record" in n) for n in new["notes"]) if f["rule"] == "DEP-ADVISORY" else False
            skipped = any(v["repo"] == f["repo"] and
                          (v["path"] == f["path"] or f["path"].startswith(v["path"] + "/")) and
                          not (f["repo"] == "web-live" and v.get("reason") in {
                              "Sensitive query parameter excluded from reflection review.",
                              "Per-route query review limit reached."})
                          for v in new.get("inventory", {}).get("skipped", []))
            dynamic_passed = f["repo"] == "dynamic" and any(
                c["id"] == f["path"].removeprefix("api/") and c["status"] == "passed"
                for c in new.get("checks", []))
            web_passed = False
            if f["repo"] == "web-live":
                for route in new.get("web_plan", {}).get("selected", []):
                    if route["host"] + route["path"] != f["path"]:
                        continue
                    check_id = route["id"] + ("_" + f["detail"] if f["rule"] == "WEB-HTML-REFLECTION" else "")
                    if any(c["id"] == check_id and c["status"] == "passed"
                           for c in new.get("checks", [])):
                        web_passed = True
                        break
            unavailable = "inventory" in new and not dynamic_passed and not web_passed and not any(v["repo"] == f["repo"] and v["path"] == f["path"] for v in new["inventory"]["scanned"])
            if f["rule"] == "OSV-LOCK":
                def database_digest(report):
                    return next((v.get("proof",{}).get("database_sha256") for v in report.get("inventory",{}).get("scanned",[])
                                 if v["repo"]==f["repo"] and v["path"]==f["path"]), None)
                incomplete = not database_digest(old) or database_digest(old) != database_digest(new)
            uncertain = incomplete or skipped or unavailable or bool(added) or f.get("match_confidence") != "structural"
            result["needs_review" if uncertain else "resolved"].append(f)
        for f in added:
            result["needs_review" if missing else "new"].append(f)
    return result
