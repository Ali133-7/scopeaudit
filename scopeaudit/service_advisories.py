"""Opt-in public NVD candidates for sanitized service CPEs, never exploit claims."""
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from . import evidence, jobs, network, reports
from .scope import AuditError, authorized, load_scope, redact, require

ENGINE = "1.9.0-service-research"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,9}")
COMPONENT = re.compile(r"[A-Za-z0-9_+.-]{1,80}")


def cpe23(value):
    if not isinstance(value, str):
        return None
    if value.startswith("cpe:/"):
        parts = value[5:].split(":")
        if len(parts) != 4:
            return None
        candidate = [*parts, *(["*"] * 7)]
    elif value.startswith("cpe:2.3:"):
        candidate = value.split(":")[2:]
        if len(candidate) != 11:
            return None
    else:
        return None
    if candidate[0] not in {"a", "h", "o"} or not all(
            COMPONENT.fullmatch(x) for x in candidate[1:4]):
        return None
    if any(x != "*" and not COMPONENT.fullmatch(x) for x in candidate[4:]):
        return None
    if not re.search(r"[0-9]", candidate[3]) or redact(value) != value:
        return None
    return "cpe:2.3:" + ":".join(candidate)


def _cache_path(state, cpe):
    return Path(state) / "research" / ("nvd-" + hashlib.sha256(cpe.encode()).hexdigest() + ".json")


def fetch(cpe):
    url = API + "?cpeName=" + quote(cpe, safe="") + "&isVulnerable&resultsPerPage=20"
    data = network.request(url, {"Accept": "application/json", "User-Agent": "ScopeAudit/1.9"})
    require(isinstance(data, dict) and type(data.get("totalResults")) is int and
            isinstance(data.get("vulnerabilities"), list), "Unexpected NVD response.")
    matches = []
    for item in data["vulnerabilities"][:20]:
        cve = item.get("cve", {}) if isinstance(item, dict) else {}
        ident = cve.get("id") if isinstance(cve, dict) else None
        if not isinstance(ident, str) or not CVE.fullmatch(ident):
            continue
        metrics = cve.get("metrics", {})
        score, level = None, "info"
        if isinstance(metrics, dict):
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
                rows = metrics.get(key, [])
                if rows and isinstance(rows, list) and isinstance(rows[0], dict):
                    vector = rows[0].get("cvssData", {})
                    if isinstance(vector, dict) and isinstance(vector.get("baseScore"), (int, float)):
                        score = float(vector["baseScore"])
                        level = ("critical" if score >= 9 else "high" if score >= 7 else
                                 "medium" if score >= 4 else "low")
                        break
        matches.append({"id": ident, "cvss_score": score, "published": cve.get("published"),
                        "last_modified": cve.get("lastModified"), "nvd_severity": level})
    return {"cpe": cpe, "retrieved": datetime.now(timezone.utc).isoformat(),
            "total_results": data["totalResults"], "matches": matches,
            "source": API}


def _valid_record(record, cpe):
    require(isinstance(record, dict) and record.get("cpe") == cpe and
            type(record.get("total_results")) is int and record["total_results"] >= 0 and
            isinstance(record.get("matches"), list) and len(record["matches"]) <= 20 and
            isinstance(record.get("retrieved"), str) and len(record["retrieved"]) <= 40,
            "NVD cache identity or format mismatch.")
    try:
        datetime.fromisoformat(record["retrieved"])
    except ValueError:
        raise AuditError("NVD cache retrieval date is invalid.") from None
    for hit in record["matches"]:
        require(isinstance(hit, dict) and isinstance(hit.get("id"), str) and
                CVE.fullmatch(hit["id"]) and hit.get("nvd_severity") in {
                    "info", "low", "medium", "high", "critical"} and
                (hit.get("cvss_score") is None or
                 type(hit["cvss_score"]) in {int, float} and 0 <= hit["cvss_score"] <= 10),
                "NVD cache contains an invalid candidate.")


def run(db, state, source_job, online=False):
    source = jobs.report_for(db, source_job)
    require("network_services" in source and source.get("version") == "1.9.0",
            "A completed Nmap service inventory is required.")
    scope_path = jobs.job(db, source_job)["scope"]
    cfg, signature = load_scope(scope_path)
    require(source["scope_sha256"] == signature, "Network scope changed. Start a fresh inventory.")
    services = source["network_services"]
    choices = {}
    skipped = []
    for service in services:
        if service["state"] != "open":
            continue
        acceptable = [x for x in (cpe23(x) for x in service["cpes"]) if x]
        if not acceptable:
            skipped.append({"repo": "network", "path": service["ip"] + "/tcp/" + str(service["port"]),
                            "reason": "No exact versioned CPE; vendor review is required."})
        for cpe in acceptable:
            choices.setdefault(cpe, []).append(service)
    require(len(choices) <= 4, "Select at most four distinct versioned CPEs for one public research job.")
    jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            with db:
                db.execute("INSERT INTO job_versions VALUES(?,?)", (jid, ENGINE))
                db.execute("UPDATE jobs SET status='running',hash=? WHERE id=?", (signature, jid))
                jobs.event(db, jid, "Public CPE research started." if online else "Cached CPE research started.")
            deadline = time.monotonic() + cfg["limits"]["job_seconds"]

            def guard():
                authorized(cfg)
                require(jobs.digest(Path(scope_path).read_bytes()) == signature,
                        "Network scope changed during research.")
                require(not jobs.job(db, jid)["stop"], "Research stopped by operator.")
                require(time.monotonic() < deadline, "Research deadline exceeded.")

            findings, notes = [], ["CPE matches are candidates only; confirm Nmap fingerprint, vendor build, backports and advisory conditions."]
            if source.get("synthetic_input"):
                notes.append("Synthetic Nmap input: NVD candidates demonstrate the workflow and are not live target findings.")
            results = {}
            for index, (cpe, matched_services) in enumerate(choices.items()):
                guard()
                path = _cache_path(state, cpe)
                if online:
                    if index:
                        until = time.monotonic() + 6
                        while time.monotonic() < until:
                            guard()
                            time.sleep(min(0.2, until - time.monotonic()))
                    record = jobs.bounded(fetch, (cpe,), guard,
                                          min(cfg["limits"]["task_seconds"],
                                              max(1, deadline - time.monotonic())))
                    reports.save(path, json.dumps(record))
                else:
                    require(path.is_file(), "No cached NVD result for a service. Use --online explicitly.")
                    record = json.loads(path.read_text())
                _valid_record(record, cpe)
                results[cpe] = record
                if record["total_results"] > len(record["matches"]):
                    notes.append("NVD result list truncated for one CPE; review the official query.")
                for service in matched_services:
                    for hit in record["matches"]:
                        ident = hit["id"]
                        location = service["ip"] + "/tcp/" + str(service["port"])
                        ref = {"id": ident, "source": "NVD CPE candidate", "url":
                               "https://nvd.nist.gov/vuln/detail/" + ident,
                               "retrieved": record["retrieved"], "affected": [cpe], "fixed": []}
                        findings.append({"repo": "network", "path": location, "line": None,
                            "rule": "NVD-" + ident, "detail": cpe,
                            "severity": "info" if source.get("synthetic_input") else hit["nvd_severity"],
                            "confidence": "low",
                            "reason": "NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.",
                            "fix": "Confirm the installed build and vendor advisory, then patch or remove exposure if affected.",
                            "asvs": [], "tools": ["Nmap", "NVD"], "model": None,
                            "anchor": evidence.key(location, cpe, ident), "references": [ref],
                            "evidence": [{"id": service["evidence_id"], "tool": "Nmap",
                                "rule_id": "SERVICE-VERSION", "file": location, "line": None,
                                "source_file": "approved Nmap XML", "source_sha256": service["source_sha256"],
                                "facts": {"service": service["service"], "product": service["product"],
                                          "version": service["version"], "cpe": cpe}},
                                {"id": "nvd-" + evidence.key(cpe, ident, record["retrieved"])[:24],
                                 "tool": "NVD", "rule_id": ident, "file": location, "line": None,
                                 "source_file": API, "source_sha256": None,
                                 "facts": {"retrieved": record["retrieved"],
                                           "cvss_score": hit.get("cvss_score"),
                                           "published": hit.get("published")}}]})
            guard()
            report = {**source, "version": "1.9.0", "job": jid,
                      "started": jobs.job(db, jid)["created"],
                      "finished": datetime.now(timezone.utc).isoformat(),
                      "scanners": {**source["scanners"], "nvd": "public API" if online else "cached"},
                      "notes": source["notes"] + notes,
                      "inventory": {"scanned": source["inventory"]["scanned"],
                                    "skipped": source["inventory"]["skipped"] + skipped},
                      "source_counts": {**source["source_counts"],
                                        "nvd_cpes": len(results),
                                        "nvd_candidates": len(findings)},
                      "research_source_job": source_job,
                      "research_complete": bool(results) and all(
                          r["total_results"] == len(r["matches"]) for r in results.values()),
                      "findings": reports.normalized(findings)}
            for fmt in ("md", "json", "sarif"):
                reports.save(state / "reports" / jid / ("report." + fmt), reports.render(report, fmt))
            with db:
                db.execute("UPDATE jobs SET status='completed',report=? WHERE id=?",
                           (json.dumps(report), jid))
                jobs.event(db, jid, "Public CPE research completed.")
            return jid
    except (AuditError, OSError, ValueError, TypeError) as error:
        message = str(error) if isinstance(error, AuditError) else "Public research response unavailable."
        with db:
            db.execute("UPDATE jobs SET status='failed',reason=? WHERE id=?", (message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None
