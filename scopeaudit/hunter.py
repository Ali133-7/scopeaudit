"""Build a local review queue and disclosure drafts from completed ScopeAudit evidence."""
import hashlib
import json
import os
import re
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from . import evidence, jobs, reports
from .scope import AuditError, LIMIT, redact, require


STATES = {
    "new": "First observation",
    "recurring": "Observed again",
    "returned": "Observed after a gap",
    "needs_retest": "Needs a retest",
    "check_passed": "Matching retest passed",
}
DISPOSITIONS = ("open", "reviewed", "reported", "dismissed")


def scope_hash(path):
    try:
        with Path(path).open("rb") as source:
            content = source.read(LIMIT + 1)
    except OSError:
        raise AuditError("Could not read the scope file for evidence review.") from None
    require(len(content) <= LIMIT, "Scope exceeds size limit.")
    return hashlib.sha256(content).hexdigest()


def clean(value):
    value = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+", r"\1 [redacted]", str(value))
    value = re.sub(r"\?[^\s#]*=[^\s#]*", "?[redacted]", value)
    return " ".join(redact(value).split())[:700]


def observations(finding, job):
    # Older imports could merge different parameters into the same normalized finding.
    if finding.get("repo") == "web":
        groups = defaultdict(list)
        for item in finding.get("evidence", []):
            facts = item.get("facts", {})
            key = (item.get("tool"), item.get("rule_id"), facts.get("origin"), facts.get("parameter"))
            groups[key].append(item)
        for key, items in groups.items():
            identity = (evidence.key(finding["repo"], finding["path"], *key) if key[2]
                        else evidence.key(job, key, finding["finding_id"]))
            yield identity, key[2], key[3], items
        if groups:
            return
    identity = finding.get("fingerprint") or finding["finding_id"]
    if finding.get("match_confidence") != "structural":
        identity = evidence.key(job, identity)
    yield identity, None, None, finding.get("evidence", [])


def sequential(old_finish, new_start):
    if not old_finish or not new_start:
        return False
    try:
        return datetime.fromisoformat(new_start) > datetime.fromisoformat(old_finish)
    except (ValueError, TypeError):
        return False


def record(cases, stream, report, number):
    job = report["job"]
    checks = {(c["id"], c.get("type")): c for c in report.get("checks", [])}
    failed = {c["evidence_id"]: key for key, c in checks.items()
              if c.get("status") == "failed" and c.get("evidence_id")}
    seen = set()
    for finding in report["findings"]:
        for identity, origin, parameter, items in observations(finding, job):
            cid = evidence.key(stream, identity)
            refs = sorted({item["id"] for item in items if item.get("id")})
            check_keys = {failed[ref] for ref in refs if ref in failed}
            if cid in seen:
                cases[cid]["evidence_ids"] = sorted(set(cases[cid]["evidence_ids"]) | set(refs))
                cases[cid]["_checks"].update(check_keys)
                continue
            seen.add(cid)
            prior = cases.get(cid)
            status = "new"
            if prior:
                status = "returned" if prior["_number"] < number - 1 else "recurring"
            cases[cid] = {
                "id": cid, "status": status, "rule": clean(finding["rule"]),
                "severity": finding["severity"], "confidence": finding["confidence"],
                "component": clean(finding["repo"]), "location": clean(finding["path"]),
                "origin": clean(origin) if origin else None,
                "line": finding.get("line"), "parameter": clean(parameter) if parameter else None,
                "observation": clean(finding.get("reason", "")), "remediation": clean(finding.get("fix", "")),
                "sources": sorted({clean(i["tool"]) for i in items if i.get("tool")} or
                                  {clean(t) for t in finding.get("tools", [])}),
                "evidence_ids": refs, "first_job": prior["first_job"] if prior else job,
                "last_job": job, "last_seen": report.get("finished"),
                "observed_runs": (prior["observed_runs"] if prior else 0) + 1,
                "retest": None, "_checks": check_keys, "_number": number, "source_finding_id": finding["finding_id"],
            }
    return {"number": number, "job": job, "started": report.get("started"), "checks": checks}


def retests(cases, latest, verified):
    for case in cases.values():
        if case["_number"] == latest["number"]:
            continue
        case["status"] = "needs_retest"
        if not sequential(case["last_seen"], latest["started"]):
            continue
        proof = verified.get((case["last_job"], latest["job"], case["source_finding_id"]))
        refs = []
        if proof is not None:
            if proof["status"] == "passed":
                refs.append(proof["evidence_id"])
        elif case["_checks"]:
            matches = [latest["checks"].get(key) for key in case["_checks"]]
            if all(c and c["status"] == "passed" and c.get("evidence_id") for c in matches):
                refs = sorted({c["evidence_id"] for c in matches})
        if refs:
            case["status"] = "check_passed"
            case["retest"] = {"job": latest["job"], "evidence_ids": refs}


def collect(db, signature):
    streams, latest = defaultdict(dict), {}
    processed = aggregates = 0
    db.execute("SAVEPOINT hunter_snapshot")
    try:
        verified = {(v["before_job"], v["after_job"], v["finding_id"]): v for v in db.execute(
            "SELECT v.* FROM verified_findings v JOIN jobs j ON j.id=v.after_job WHERE j.hash=?", (signature,))}
        decisions = {d["case_id"]: d for d in db.execute("SELECT * FROM hunter_decisions WHERE scope_hash=?", (signature,))}
        rows = db.execute("""
            SELECT j.id, j.report, v.engine FROM jobs j LEFT JOIN job_versions v ON v.job=j.id
            WHERE j.hash=? AND j.status='completed' AND j.report IS NOT NULL
            ORDER BY julianday(json_extract(j.report,'$.finished')), j.rowid""", (signature,))
        for row in rows:
            report = json.loads(row["report"])
            require(report.get("job") == row["id"] and report.get("scope_sha256") == signature,
                    "Stored report identity or scope is inconsistent.")
            if "workflow_stages" in report:
                aggregates += 1
                continue
            # Reports with different tools or coverage policies cannot close each other's cases.
            stream = evidence.key(signature, row["engine"] or report.get("version"), report.get("policy") or row["id"])
            number = latest[stream]["number"] + 1 if stream in latest else 1
            latest[stream] = record(streams[stream], stream, report, number)
            processed += 1
        incomplete = {r["status"]: r["n"] for r in db.execute(
            "SELECT status,count(*) AS n FROM jobs WHERE hash=? AND status!='completed' GROUP BY status", (signature,))}
    finally:
        db.execute("RELEASE hunter_snapshot")
    for stream, cases in streams.items():
        retests(cases, latest[stream], verified)
        for cid, case in cases.items():
            decision = decisions.get(cid)
            case["disposition"] = decision["disposition"] if decision else "open"
            case["reference"] = decision["reference"] if decision else None
    queue = [{k: v for k, v in item.items() if not k.startswith("_")}
             for stream in streams.values() for item in stream.values()]
    queue.sort(key=lambda c: (c["status"] == "check_passed" or c["disposition"] in {"reported", "dismissed"},
                              reports.RANK.get(c["severity"], 5),
                              reports.RANK.get(c["confidence"], 5), c["location"], c["id"]))
    return {"scope_sha256": signature, "completed_reports": processed, "workflow_summaries": aggregates,
            "incomplete_jobs": incomplete, "counts": dict(Counter(c["status"] for c in queue)), "cases": queue}


def draft(case):
    md = reports.md
    where = case["component"] + "/" + case["location"]
    if case["line"]:
        where += ":" + str(case["line"])
    lines = ["# " + md(case["rule"]) + " — " + md(where), "", "Local disclosure draft for human review.", "",
             "- **Review status** " + STATES[case["status"]], "- **Reported severity** " + md(case["severity"]),
             "- **Confidence** " + md(case["confidence"]), "- **Affected location** " + md(where)]
    if case["origin"]:
        lines.append("- **Origin** " + md(case["origin"]))
    lines.append("- **Analyst disposition** " + md(case["disposition"]))
    lines.append("- **Local case ID** " + md(case["id"]))
    if case["reference"]:
        lines.append("- **Ticket reference** " + md(case["reference"]))
    if case["parameter"]:
        lines.append("- **Parameter** " + md(case["parameter"]))
    lines += ["", "## Observation", "", md(case["observation"]) or "Needs analyst input.",
              "", "## Supporting evidence", "", "Latest observation in job " + md(case["last_job"]) +
              " from " + (", ".join(map(md, case["sources"])) or "an unspecified source") + ".", ""]
    lines.extend("- " + md(ref) for ref in case["evidence_ids"])
    if not case["evidence_ids"]:
        lines.append("No evidence reference is available for this observation.")
    if case["retest"]:
        lines += ["", "Matching check passed in job " + md(case["retest"]["job"]) + ".", ""]
        lines.extend("- " + md(ref) for ref in case["retest"]["evidence_ids"])
    lines += ["", "## Impact", "", "Analyst to document the verified effect on the affected asset.",
              "", "## Suggested remediation", "", md(case["remediation"]) or "Needs analyst input."]
    return "\n".join(lines) + "\n"


def publish(db, signature, output):
    root = Path(output) / ("scope-" + signature[:24])
    root.mkdir(parents=True, exist_ok=True)
    with jobs.lock(root, "publish", wait=True):
        review = collect(db, signature)
        data = json.dumps(review, ensure_ascii=False, indent=2) + "\n"
        version = "review-" + evidence.key("hunter-review-v1", data)[:24]
        folder = root / version
        if not folder.exists():
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                stage = Path(tmp) / "snapshot"
                stage.mkdir()
                lines = ["# ScopeAudit review queue", "", f"Completed source reports: {review['completed_reports']}.",
                         f"Workflow summaries excluded from duplicate counting: {review['workflow_summaries']}.",
                         "", f"Cases: {len(review['cases'])}."]
                if review["incomplete_jobs"]:
                    lines += ["", "Incomplete jobs: " + ", ".join(k + " " + str(v) for k, v in
                             sorted(review["incomplete_jobs"].items())) + "."]
                for case in review["cases"]:
                    path = "cases/" + case["id"] + ".md"
                    reports.save(stage / path, draft(case))
                    label = case["rule"] + " · " + case["location"]
                    if case["parameter"]:
                        label += " · " + case["parameter"]
                    lines += ["", "- [" + reports.md(label) + "](" + path + ") · " + reports.md(case["severity"]) +
                              " · " + STATES[case["status"]] + " · " + reports.md(case["disposition"]) +
                              " · `" + case["id"][:12] + "`"]
                reports.save(stage / "index.md", "\n".join(lines) + "\n")
                reports.save(stage / "review.json", data)
                os.rename(stage, folder)
        latest = root / "index.md"
        pointer = "# ScopeAudit\n\n[Open current review queue](" + version + "/index.md)\n"
        if not latest.exists() or latest.read_text(encoding="utf-8") != pointer:
            reports.save(latest, pointer)
        return folder


def run(db, scope, output, watch=False):
    previous = generation = None
    while True:
        # Poll the cheap SQLite generation; rescan evidence only after another connection writes.
        signature = scope_hash(scope)
        current = signature, db.execute("PRAGMA data_version").fetchone()[0]
        if current != generation:
            folder = publish(db, signature, output)
            if folder != previous:
                print(folder / "index.md", flush=True)
            previous, generation = folder, current
        if not watch:
            return
        time.sleep(5)


def mark(db, scope, case_id, disposition, reference=None):
    signature = scope_hash(scope)
    require(disposition in DISPOSITIONS and re.fullmatch(r"[0-9a-f]{8,64}", case_id), "Invalid case ID or disposition.")
    require(reference is None or (re.fullmatch(r"[\w.-]{1,80}", reference, re.ASCII) and redact(reference) == reference),
            "Use a short ticket reference containing letters, digits, dots, underscores or hyphens.")
    matches = [c["id"] for c in collect(db, signature)["cases"] if c["id"].startswith(case_id)]
    require(len(matches) == 1, "Use an unambiguous case ID from this scope's queue.")
    case_id = matches[0]
    with db:
        db.execute("""
            INSERT INTO hunter_decisions VALUES(?,?,?,?)
            ON CONFLICT(scope_hash,case_id) DO UPDATE SET
                disposition=excluded.disposition, reference=coalesce(excluded.reference,hunter_decisions.reference)
            WHERE disposition!=excluded.disposition OR (excluded.reference IS NOT NULL AND reference IS NOT excluded.reference)
            """, (signature, case_id, disposition, reference))
