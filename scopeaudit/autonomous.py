"""Deterministic, bounded API review from an approved local OpenAPI inventory."""
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from . import api_coverage, dynamic, jobs, network, reports, risk_map, test_catalog, triage
from .scope import AuditError, authorized, inside, kind, load_scope, redact, rel, require

ENGINE = "1.7.0-auto"


def validate_config(cfg):
    policy = cfg["autonomous"]
    require(isinstance(policy, dict) and set(policy) == {
        "repo", "openapi_file", "paths", "account", "required_headers",
        "max_requests", "min_interval_ms", "include_approved_cases"},
        "Invalid autonomous review policy.")
    require("dynamic" in cfg, "Autonomous review requires an approved dynamic origin and accounts.")
    repo = next((r for r in cfg["repos"] if r["id"] == policy["repo"]), None)
    require(repo and "root" in repo and "openapi" in repo["sources"] and
            kind(rel(policy["openapi_file"])) == "openapi" and
            inside(policy["openapi_file"], repo["directories"]),
            "Select an approved local OpenAPI file for autonomous review.")
    paths = policy["paths"]
    require(isinstance(paths, list) and len(paths) <= 30 and len(set(paths)) == len(paths) and
            (paths or policy["include_approved_cases"]), "Select approved exact API paths.")
    for route in paths:
        dynamic.path(route)
        require("{" not in route and "}" not in route and redact(route) == route,
                "Autonomous paths must be concrete and secret-free.")
    require(policy["account"] in cfg["dynamic"]["accounts"], "Unknown approved test account.")
    headers = policy["required_headers"]
    require(isinstance(headers, list) and 1 <= len(headers) <= 8 and
            len(set(headers)) == len(headers) and set(headers) <= dynamic.SAFE_HEADERS,
            "Choose approved security-header names.")
    require(type(policy["max_requests"]) is int and 1 <= policy["max_requests"] <= 60 and
            type(policy["min_interval_ms"]) is int and 200 <= policy["min_interval_ms"] <= 5000 and
            type(policy["include_approved_cases"]) is bool,
            "Invalid autonomous request budget or interval.")


def plan(cfg):
    authorized(cfg)
    validate_config(cfg)
    policy = cfg["autonomous"]
    matrix = api_coverage.coverage(cfg, policy["repo"], policy["openapi_file"])
    approved = set(policy["paths"])
    available = {row["path"] for row in matrix["operations"] if row["method"] == "GET"}
    require(approved <= available, "An autonomous path is absent from approved OpenAPI GET operations.")
    selected, skipped = [], []
    case_types = {case["id"]: case["type"] for case in cfg["dynamic"]["cases"]}
    for row in matrix["operations"]:
        route, method = row["path"], row["method"]
        if method != "GET":
            reason = "Non-GET operation needs an explicit fixture case."
        elif "{" in route or "}" in route:
            reason = "Path template needs an owned concrete fixture."
        elif route not in approved:
            reason = "GET route outside autonomous allowlist."
        else:
            ident = "auto_" + hashlib.sha256(route.encode()).hexdigest()[:16]
            selected.append({"id": ident, "type": "headers", "path": route,
                             "account": policy["account"],
                             "required_headers": policy["required_headers"]})
            continue
        if policy["include_approved_cases"] and row["case_ids"]:
            reason = ("Declared manual review; no automatic request." if
                      all(case_types[ident] == "manual" for ident in row["case_ids"]) else
                      "Handled by an explicit approved fixture case.")
        skipped.append({"repo": policy["repo"], "path": route,
                        "method": method, "reason": reason})
    cases = (list(cfg["dynamic"]["cases"]) if policy["include_approved_cases"] else []) + selected
    require(cases, "No approved autonomous checks were selected.")
    execution = {"base_url": cfg["dynamic"]["base_url"],
                 "accounts": cfg["dynamic"]["accounts"], "cases": cases,
                 "max_requests": policy["max_requests"],
                 "min_interval_ms": policy["min_interval_ms"]}
    dynamic.validate_config(execution)
    cost = sum(test_catalog.AUTOMATED.get(c["type"], 0) for c in cases)
    return {"origin": execution["base_url"], "spec_sha256": matrix["spec_sha256"],
            "selected": [{"id": c["id"], "type": c["type"],
                          "path": c.get("path", c.get("write_path")),
                          "requests": test_catalog.AUTOMATED.get(c["type"], 0)} for c in cases],
            "skipped": skipped, "request_cost": cost,
            "max_requests": policy["max_requests"], "min_interval_ms": policy["min_interval_ms"],
            "execution": execution}


def run(db, state, scope_path, jid=None, resume=False):
    cfg, signature = load_scope(scope_path)
    require("autonomous" in cfg, "Add an approved autonomous review policy.")
    if jid is None:
        jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            row = jobs.job(db, jid)
            require(row["status"] in {"queued", "running", "interrupted", "paused"},
                    "Autonomous job is terminal. Start a fresh job.")
            engine = db.execute("SELECT engine FROM job_versions WHERE job=?", (jid,)).fetchone()
            require(engine is None or engine[0] == ENGINE, "Job belongs to another scanner.")
            require(row["hash"] in (None, signature), "Autonomous scope changed. Start a fresh job.")
            with db:
                db.execute("INSERT OR IGNORE INTO job_versions VALUES(?,?)", (jid, ENGINE))
                db.execute("UPDATE jobs SET status='running',hash=?,stop=?,reason=NULL WHERE id=?",
                           (signature, 0 if resume else row["stop"], jid))
                jobs.event(db, jid, "Approved autonomous review started.")
            deadline = time.monotonic() + cfg["limits"]["job_seconds"]

            def guard():
                authorized(cfg)
                require(jobs.digest(Path(scope_path).read_bytes()) == signature,
                        "Autonomous scope changed or was revoked.")
                if jobs.job(db, jid)["stop"]:
                    raise jobs.Paused("Stopped by operator. Resume repeats approved checks.")
                require(time.monotonic() < deadline, "Autonomous job deadline exceeded.")

            guard()
            planned = plan(cfg)
            guard()
            checks, findings, count = jobs.bounded(dynamic.execute,
                (cfg, planned["execution"]), guard, min(cfg["limits"]["job_seconds"],
                                                        max(1, deadline - time.monotonic())))
            guard()
            policy = cfg["autonomous"]
            current_spec = api_coverage.coverage(cfg, policy["repo"], policy["openapi_file"])
            require(current_spec["spec_sha256"] == planned["spec_sha256"],
                    "Approved OpenAPI input changed during autonomous review.")
            report = {"version": "2.3.0", "job": jid,
                      "authorization": redact(cfg["authorization"]["reference"]),
                      "started": row["created"], "finished": datetime.now(timezone.utc).isoformat(),
                      "policy": jobs.digest(json.dumps([policy, cfg["dynamic"],
                                                       planned["spec_sha256"]], sort_keys=True).encode()),
                      "scope_sha256": signature, "scanners": {"api": ENGINE}, "files": 1,
                      "inventory": {"scanned": [{"repo": policy["repo"],
                          "path": policy["openapi_file"], "sha256": planned["spec_sha256"],
                          "kind": "openapi"}], "skipped": planned["skipped"]},
                      "notes": ["Automatic selection is limited to approved concrete GET paths. "
                                "Other operations need explicit fixture cases or human review."],
                      "requests": count, "checks": checks, "findings": findings,
                      "autonomous_plan": {k: v for k, v in planned.items() if k != "execution"}}
            report["risk_map"] = risk_map.build(cfg, policy["repo"], policy["openapi_file"],
                                                report, signature)
            llm = cfg.get("provider", {"name": "none"})
            for finding in report["findings"]:
                if llm["name"] == "none":
                    break
                guard()
                remaining = min(llm.get("timeout_seconds", 20) + 4,
                                deadline - time.monotonic() - 3)
                if remaining < 1:
                    report["notes"].append("Model time budget exhausted. Human review required.")
                    break
                try:
                    finding["model"] = jobs.bounded(network.explain,
                        (llm, finding, None), guard, remaining)
                    finding["triage_state"], finding["triage_note"] = triage.review(finding)
                except AuditError as error:
                    guard()
                    report["notes"].append("Optional interpretation unavailable. " + str(error))
                    break
            guard()
            for fmt in ("md", "json", "sarif"):
                reports.save(state / "reports" / jid / ("report." + fmt), reports.render(report, fmt))
            with db:
                db.execute("UPDATE jobs SET status='completed',report=?,reason=NULL WHERE id=?",
                           (json.dumps(report), jid))
                jobs.event(db, jid, "Autonomous review completed.")
            return jid
    except jobs.Paused as error:
        with db:
            db.execute("UPDATE jobs SET status='paused',reason=? WHERE id=?", (str(error), jid))
            jobs.event(db, jid, str(error))
        raise
    except (AuditError, OSError) as error:
        message = str(error) if isinstance(error, AuditError) else "Approved source or state unavailable."
        status = "paused" if "Protection or service-limit response" in message else "failed"
        with db:
            db.execute("UPDATE jobs SET status=?,reason=? WHERE id=?", (status, message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None
    except KeyboardInterrupt:
        with db:
            db.execute("UPDATE jobs SET status='interrupted',reason=? WHERE id=?",
                       ("Interrupted; resume repeats approved checks.", jid))
            jobs.event(db, jid, "Autonomous review interrupted.")
        raise
