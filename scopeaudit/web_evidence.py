"""Bounded import of external web observations without retaining payloads or responses."""
import csv
import hashlib
import io
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import api_link, header_capture, web_methodology
from .scope import AuditError, authorized, load_scope, redact, require

RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
SEVERITY = {"critical", "high", "medium", "low", "info"}
INPUTS = (("nuclei-jsonl", "nuclei"), ("zap-json", "zap"),
          ("sqlmap-csv", "sqlmap"), ("nuclei-har", "header_har"))
CSV_FIELDS = ["Target URL", "Place", "Parameter", "Technique(s)", "Note(s)"]
FIX = {"xss": "Review context-aware output encoding and validate the finding on an approved fixture.",
       "header": "Review whether X-Content-Type-Options: nosniff is appropriate for this response.",
       "sqli": "Review parameterized database queries and validate the finding on an approved fixture.",
       "access": "Review object-level authorization and validate with approved test accounts.",
       "other": "Review the scanner rule, application context and a safe local verification plan."}
ASVS = {"xss": "1.2.1", "sqli": "1.2.4", "access": "8.2.2"}


def category(value):
    words = str(value).lower()
    if "xss" in words or "cross site scripting" in words or "cross-site scripting" in words:
        return "xss"
    if "sqli" in words or "sql injection" in words:
        return "sqli"
    if "idor" in words or "bola" in words or "object level authorization" in words:
        return "access"
    return "other"


def observations(cfg, fmt, source_path):
    authorized(cfg)
    require("web" in cfg and fmt in dict(INPUTS), "Unsupported approved web result format.")
    lines, digest = web_methodology.read_lines(source_path)
    line_limit = 5001 if fmt == "sqlmap-csv" else 5000
    require(fmt == "nuclei-har" or len(lines) <= line_limit, "Scanner result line limit exceeded.")
    raw = "\n".join(lines)
    counts = {"accepted": 0, "out_of_scope": 0, "invalid": 0, "duplicate": 0}
    records, seen = [], set()

    def add(tool, rule_id, url, severity, confidence, kind, parameter=None):
        authorized(cfg)
        if not isinstance(rule_id, str) or not RULE.fullmatch(rule_id) or redact(rule_id) != rule_id:
            counts["invalid"] += 1
            return
        route, rejection = web_methodology.approved_route(cfg["web"], url)
        if rejection:
            counts[rejection] += 1
            return
        host, path, params = route
        scheme, _, port = web_methodology.origin_key(url.strip())
        origin = scheme + "://" + host + ":" + str(port)
        if parameter is None and len(params) == 1:
            parameter = params[0]
        if parameter is not None and (not isinstance(parameter, str) or
                                      not web_methodology.PARAM.fullmatch(parameter)):
            counts["invalid"] += 1
            return
        key = (tool, rule_id, origin, path, parameter, kind)
        if key in seen:
            counts["duplicate"] += 1
            return
        seen.add(key)
        counts["accepted"] += 1
        identity = json.dumps([tool, rule_id, origin, path, parameter, kind, digest], separators=(",", ":"))
        records.append({"tool": tool, "rule_id": rule_id, "origin": origin,
                        "host": host, "path": path,
                        "parameter": parameter, "category": kind,
                        "severity": severity if severity in SEVERITY else "info",
                        "confidence": confidence, "source_sha256": digest, "source_format": fmt,
                        "evidence_id": "web-" + hashlib.sha256(identity.encode()).hexdigest()[:24]})

    try:
        if fmt == "nuclei-jsonl":
            for line in lines:
                if not line.strip():
                    continue
                item = json.loads(line)
                require(isinstance(item, dict), "Invalid Nuclei JSONL record.")
                if item.get("type") != "http" or item.get("matched-status", True) is False:
                    counts["invalid"] += 1
                    continue
                info = item.get("info", {})
                require(isinstance(info, dict), "Invalid Nuclei info block.")
                tags = info.get("tags", [])
                if isinstance(tags, str):
                    tags = tags.split(",")
                add("Nuclei", item.get("template-id"), item.get("matched-at"),
                    info.get("severity", "info"), "low",
                    category(" ".join(tags) if isinstance(tags, list) else ""))
        elif fmt == "nuclei-har":
            for url in header_capture.inspect(cfg, raw, counts):
                add("Nuclei", header_capture.RULE, url, "low", "high", "header")
        elif fmt == "sqlmap-csv":
            reader = csv.reader(io.StringIO(raw.lstrip("\ufeff")), strict=True)
            require(next(reader, None) == CSV_FIELDS, "Expected a sqlmap summary CSV header.")
            for row in reader:
                if len(row) != len(CSV_FIELDS):
                    counts["invalid"] += 1
                    continue
                url, place, parameter, techniques, notes = row
                if (place.upper() not in {"GET", "POST", "URI", "COOKIE", "USER-AGENT", "REFERER",
                                          "HOST", "CUSTOM POST", "CUSTOM HEADER"} or
                        not re.fullmatch(r"[BEUSTQ]+", techniques) or
                        notes.strip() or not parameter or redact(parameter) != parameter):
                    counts["invalid"] += 1
                    continue
                rule = "reported-injection-" + place.lower().replace(" ", "-")
                add("sqlmap", rule, url, "medium", "low", "sqli", parameter)
        else:
            document = json.loads(raw)
            require(isinstance(document, dict) and isinstance(document.get("site"), list),
                    "Invalid ZAP traditional JSON report.")
            for site in document["site"]:
                require(isinstance(site, dict) and isinstance(site.get("alerts"), list),
                        "Invalid ZAP site alerts.")
                for alert in site["alerts"]:
                    require(isinstance(alert, dict) and isinstance(alert.get("instances"), list),
                            "Invalid ZAP alert instances.")
                    level = {"0": "info", "1": "low", "2": "medium", "3": "high"}.get(str(alert.get("riskcode")), "info")
                    confidence = {"1": "low", "2": "medium", "3": "high", "4": "high"}.get(
                        str(alert.get("confidence")), "low")
                    for instance in alert["instances"]:
                        require(isinstance(instance, dict), "Invalid ZAP alert instance.")
                        add("ZAP", str(alert.get("pluginid", "")), instance.get("uri"), level,
                            confidence, category(alert.get("alert", "")), instance.get("param") or None)
    except (ValueError, TypeError, KeyError, AttributeError, csv.Error, RecursionError):
        raise AuditError("Malformed scanner result. Check the documented input format.") from None
    require(len(records) <= 5000, "Scanner result limit exceeded.")
    return records, counts, digest


def build_report(cfg, signature, sources, jid, api_report=None):
    from . import evidence, reports
    require(sources and len(sources) <= len(INPUTS) and len({fmt for fmt, _ in sources}) == len(sources),
            "Select distinct supported evidence formats.")
    rows, coverage, inventory = [], {}, []
    for fmt, source_path in sources:
        found, counts, digest = observations(cfg, fmt, source_path)
        rows.extend(found)
        coverage[fmt] = counts
        inventory.append({"repo": "web", "path": "operator-supplied " + fmt,
                          "sha256": digest})
    findings = []
    groups = defaultdict(list)
    group_checks = defaultdict(list)
    dynamic = cfg.get("dynamic", {})
    api_origin = web_methodology.origin_key(dynamic["base_url"]) if dynamic.get("base_url") else None
    api_checks = {c["id"]: c for c in api_report.get("checks", [])} if api_report else {}
    compatible = {"xss": {"html_reflection"}, "sqli": {"sqli"},
                  "access": {"access", "anonymous_access"}, "other": set(), "header": set()}
    for row in rows:
        origin, host, path, param, kind = (row[k] for k in
                                          ("origin", "host", "path", "parameter", "category"))
        group = (origin, host, path, param, kind)
        groups[group].append(row["evidence_id"])
        same_origin = web_methodology.origin_key(origin) == api_origin
        linked = [c["id"] for c in dynamic.get("cases", []) if same_origin
                  and c["type"] in compatible[kind] and c.get("path") == path
                  and (c["type"] not in {"sqli", "html_reflection"} or c["parameter"] == param)]
        linked_checks = [{"case_id": cid, "status": api_checks[cid]["status"],
                          "evidence_id": api_checks[cid]["evidence_id"]}
                         for cid in linked if cid in api_checks and api_checks[cid].get("evidence_id")]
        for check in linked_checks:
            if check not in group_checks[group]:
                group_checks[group].append(check)
        findings.append({"repo": "web", "path": host + path, "line": None,
                         "rule": row["tool"].upper() + "-" + row["rule_id"],
                         "detail": kind, "locator": origin, "severity": row["severity"],
                         "confidence": row["confidence"],
                         "reason": ("X-Content-Type-Options was absent from a saved response."
                                    if kind == "header" else row["tool"] + " reported a " + kind +
                                    " observation; review its rule and application context."),
                         "fix": FIX[kind],
                         "asvs": ["v5.0.0-" + ASVS[kind]] if kind in ASVS else [],
                         "tools": [row["tool"]], "model": None,
                         "anchor": evidence.key(origin, path, param, kind, row["tool"], row["rule_id"]),
                         "references": [], "evidence": [{"id": row["evidence_id"],
                            "tool": row["tool"], "rule_id": row["rule_id"],
                            "file": host + path, "line": None,
                            "source_file": "operator-supplied " + row["source_format"],
                            "source_sha256": row["source_sha256"],
                            "facts": {"origin": origin, "category": kind, "parameter": param,
                                      "api_checks": linked_checks}}]})
    normalized = reports.normalized(findings)
    correlations = [{"origin": origin, "host": host, "path": path, "parameter": param,
                     "category": kind, "evidence_refs": sorted(ids), "api_checks": group_checks[group],
                     "status": "needs_review"}
                    for group, ids in sorted(groups.items(), key=lambda x: str(x[0]))
                    for origin, host, path, param, kind in [group]]
    return {"version": "1.4.1", "job": jid,
            "authorization": redact(cfg["authorization"]["reference"]),
            "started": datetime.now(timezone.utc).isoformat(),
            "finished": datetime.now(timezone.utc).isoformat(),
            "policy": hashlib.sha256(json.dumps([cfg["web"], sorted(coverage), "1.4.1"], sort_keys=True).encode()).hexdigest(),
            "scope_sha256": signature,
            "scanners": {fmt: "Nuclei offline header review" if fmt == "nuclei-har" else "operator-supplied"
                         for fmt in coverage}, "files": len(sources),
            "notes": ["External tool observations require human review; request and response bodies were discarded."],
            "inventory": {"scanned": inventory, "skipped": []},
            "source_counts": coverage, "correlations": correlations, "findings": normalized}


def run(db, state, scope_path, sources, api_report=None, *, expected_hashes=None):
    from . import jobs, reports
    cfg, signature = load_scope(scope_path)
    require("web" in cfg, "Add an approved web methodology policy.")
    if api_report:
        api_link.validated_report(cfg, signature, api_report)
    jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            with db:
                db.execute("INSERT INTO job_versions VALUES(?,?)", (jid, "1.4.1-web-import"))
                db.execute("UPDATE jobs SET status='running',hash=? WHERE id=?", (signature, jid))
            report = build_report(cfg, signature, sources, jid, api_report)
            if expected_hashes is not None:
                captured = {fmt: row["sha256"] for (fmt, _), row in zip(sources, report["inventory"]["scanned"])}
                require(captured == expected_hashes, "Evidence differs from the approved workflow inputs.")
            require(load_scope(scope_path)[1] == signature, "Web scope changed during import.")
            for kind in ("md", "json", "sarif"):
                reports.save(state / "reports" / jid / ("report." + kind), reports.render(report, kind))
            with db:
                db.execute("UPDATE jobs SET status='completed',report=? WHERE id=?", (json.dumps(report), jid))
                jobs.event(db, jid, "Scoped external web observations imported.")
            return jid
    except (AuditError, OSError, KeyboardInterrupt) as error:
        message = str(error) if isinstance(error, AuditError) else "Evidence import interrupted or unavailable."
        with db:
            db.execute("UPDATE jobs SET status='failed',reason=? WHERE id=?", (message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None
