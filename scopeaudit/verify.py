"""Re-run application-owned checks against the recorded, authorized fixed snapshot."""
import ast
import copy
import json
import re
import time
from pathlib import Path
import yaml

from . import analysis, evidence, jobs, native, reports, triage
from .scope import AuditError, authorized, load_scope, read_local, require

REVIEW = "needs_review"


def tls(f, source):
    root, sites = evidence.python_sites(source)
    matches = [n for n, key in sites if key == f.get("anchor")]
    if f.get("match_confidence") != "structural" or len(matches) != 1:
        return REVIEW, "A unique matching Requests call is required.", {}
    call = matches[0]
    direct = (isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)
              and call.func.value.id == "requests" and call.func.attr in {"get","post","put","delete","patch","head","options"})
    imported = any(isinstance(n, ast.Import) and any(a.name == "requests" and not a.asname for a in n.names) for n in root.body)
    rebound = any((isinstance(n, ast.Name) and n.id == "requests" and isinstance(n.ctx, ast.Store))
                  or (isinstance(n, ast.arg) and n.arg == "requests")
                  or (isinstance(n, (ast.FunctionDef,ast.ClassDef,ast.AsyncFunctionDef)) and n.name == "requests")
                  or (isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store))
                  or (isinstance(n, ast.ImportFrom) and any(a.asname == "requests" or a.name in {"requests","*"} for a in n.names))
                  or (isinstance(n, ast.alias) and n.asname == "requests") for n in ast.walk(root))
    if not direct or not imported or rebound or any(k.arg is None for k in call.keywords):
        return REVIEW, "Inspect the client binding and expanded keyword arguments.", {}
    flags = [k.value for k in call.keywords if k.arg == "verify"]
    if flags and not (len(flags)==1 and isinstance(flags[0], ast.Constant) and type(flags[0].value) is bool):
        return REVIEW, "Resolve the runtime TLS setting and CA configuration.", {}
    hits = analysis.bandit(f["path"], source) + native.semgrep(f["path"], source)
    bad = any(r["rule"] == "B501" and call.lineno <= r["line"] <= call.end_lineno for r in hits)
    facts = {"tools":["Bandit","Semgrep","Python AST"], "line":call.lineno,
             "verify": flags[0].value if flags else "Requests default", "tls_alert":bad}
    if bad or flags and not flags[0].value:
        return "failed", "The matching request disables certificate validation.", facts
    return "passed", "The matching Requests call uses certificate validation and both static scans passed at that site.", facts


def permissions(f, source, repo):
    analysis.config_scan(f["path"], source)
    doc = yaml.safe_load(source)
    policy = repo.get("ci_permissions", {}).get(f["path"], {})
    jobs_map = doc.get("jobs", {})
    trail = f.get("permission_path", [])
    targets = list(jobs_map) if trail == ["permissions"] else trail[1:2] if trail[:1] == ["jobs"] else []
    if not targets or any(k not in policy or k not in jobs_map for k in targets):
        return REVIEW, "Supply the required permissions for every targeted job.", {}
    actual = {k: jobs_map[k].get("permissions", doc.get("permissions")) for k in targets}
    if any(v is None for v in actual.values()):
        return REVIEW, "Confirm the inherited repository token defaults.", {}
    ok = all(actual[k] == policy[k] for k in targets)
    return ("passed" if ok else "failed", "Effective job permissions match the approved map." if ok else
            "Effective permissions differ from the approved map.", {"tool":"PyYAML", "jobs":targets,"matches":ok})


def semver(value):
    m = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([A-Za-z0-9.-]+))?(?:\+[A-Za-z0-9.-]+)?", value)
    if not m:
        raise ValueError
    pre = m[4]
    ids = tuple((0,int(v)) if v.isdigit() else (1,v) for v in pre.split(".")) if pre else ()
    return int(m[1]),int(m[2]),int(m[3]),not bool(pre),ids


def affected(version, rs):
    v = semver(version)
    if not rs:
        raise ValueError
    for r in rs:
        if r["type"] != "SEMVER":
            raise ValueError
        start = None
        for event in r["events"]:
            k, val = next(iter(event.items()))
            if k == "introduced":
                start = () if val == "0" else semver(val)
            elif k in {"fixed","last_affected","limit"} and start is not None:
                end = semver(val)
                if start <= v and (v < end or k == "last_affected" and v == end):
                    return True
                start = None
            else:
                raise ValueError
        if start is not None and v >= start:
            return True
    return False


def dependency(f, source):
    entries = native.lock_entries(source)
    pair = entries.get(f.get("locator"))
    if not pair or pair[0] != f["package"]:
        return REVIEW, "Identify the same package instance in the updated lock.", {}
    hits, scan = native.osv(f["path"], source)
    rs = [r for ref in f["references"] if ref["source"] == "OSV offline database" for r in ref["affected"]
          if r["package"] == pair[0] and r["ecosystem"] == "npm"]
    facts = {"tool":"OSV-Scanner", "version":pair[1],"package":pair[0],"advisory":f["advisory"],
             "database_sha256":scan["database_sha256"]}
    try:
        if not affected(f["installed"], rs):
            return REVIEW, "The documented ranges do not establish the original match.", facts
        listed = any(pair[1] in item["versions"] for ref in f["references"] for item in ref.get("listed_versions", [])
                     if item["package"]==pair[0] and item["ecosystem"]=="npm")
        bad = listed or affected(pair[1], rs) or any(h["locator"] == f["locator"] and h["advisory"] == f["advisory"] for h in hits)
    except (ValueError, KeyError):
        return REVIEW, "Confirm the advisory's applicable version ranges.", facts
    return ("failed" if bad else "passed", "Locked version remains affected." if bad else
            "The locked instance is outside the advisory ranges and the same lockfile passed the targeted rescan.", facts)


def check(f, repo, expected):
    if "root" not in repo or not expected or f["verification_plan"]["template_id"] == "manual.review":
        return REVIEW, f["verification_plan"]["check"], {}
    data = read_local(repo, f["path"])
    require(jobs.digest(data)==expected, "Fixed file changed since the audit.")
    source = data.decode("utf-8-sig")
    if f["rule"] == "B501":
        return tls(f, source)
    if f["rule"] == "CI-WRITE":
        return permissions(f, source, repo)
    return dependency(f, source)


def run(db, state, before, after, output):
    original, fixed = [jobs.report_for(db, x) for x in (before,after)]
    require(original["version"] == fixed["version"] == "1.1.0" and original["policy"] == fixed["policy"],
            "Verification requires two 1.1 audits under the same source and check policy.")
    row = jobs.job(db, after)
    cfg, signature = load_scope(row["scope"])
    require(signature == row["hash"], "Fixed scope changed. Start a fresh audit.")
    deadline = time.monotonic() + cfg["limits"]["job_seconds"]
    def guard():
        authorized(cfg)
        require(jobs.digest(Path(row["scope"]).read_bytes()) == signature and time.monotonic()<deadline,
                "Verification scope changed or deadline expired.")
    report = copy.deepcopy(original)
    files = {(v["repo"],v["path"]):v["sha256"] for v in fixed["inventory"]["scanned"]}
    report["verified_against"] = after
    for f in report["findings"]:
        guard()
        f["triage_state"], f["triage_note"] = triage.review(f)
        sha = files.get((f["repo"],f["path"]))
        repo = next(r for r in cfg["repos"] if r["id"]==f["repo"])
        try:
            status, reason, facts = jobs.bounded(check,(f,repo,sha),guard,cfg["limits"]["task_seconds"])
        except AuditError as e:
            guard()
            status,reason,facts = REVIEW,str(e),{}
        f["verification"] = {"status":status,"reason":reason,"job":after,"snapshot_sha256":sha,
                             "facts":facts,"checked_at":jobs.now(),"evidence_id":"vr-"+evidence.key(f["finding_id"],after,sha,status,reason,facts)[:32]}
    guard()
    for fmt in ("md","json","sarif"):
        reports.save(Path(output)/("report."+fmt), reports.render(report,fmt))
    with db:
        db.executemany("INSERT OR REPLACE INTO verified_findings VALUES(?,?,?,?,?)", [
            (before, after, f["finding_id"], f["verification"]["status"], f["verification"]["evidence_id"])
            for f in report["findings"]])
    return report
