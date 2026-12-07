"""Fixed-order, authorized review workflow with per-stage checkpoints."""
import ipaddress
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import (autonomous, dynamic, jobs, network_inventory, reports, risk_map, service_advisories,
               test_catalog, web_check, web_discovery, web_evidence, web_methodology)
from .scope import AuditError, authorized, load_scope, redact, require

ENGINE = "2.2.0-workflow"
ORDER = ("service_scan", "service_research", "static", "api_auto", "api_test", "web_discover", "web_check", "web_import")
TOOLS = {"service_scan": "Nmap", "service_research": "NVD", "static": "ScopeAudit static scanners",
         "api_auto": "ScopeAudit OpenAPI review", "api_test": "ScopeAudit API",
         "web_discover": "ScopeAudit link discovery",
         "web_check": "ScopeAudit web", "web_import": "Nuclei/ZAP result import"}


def validate_config(cfg):
    policy = cfg["workflow"]
    require(isinstance(policy, dict) and set(policy) == {"target", "stages", "online_research"},
            "Invalid workflow policy.")
    target = policy["target"]
    require(isinstance(target, str) and target == target.lower() and
            web_methodology.HOST.fullmatch(target) and redact(target) == target,
            "Workflow target must be one exact lowercase IPv4 address or hostname.")
    try:
        address = ipaddress.ip_address(target)
        require(isinstance(address, ipaddress.IPv4Address) and str(address) == target,
                "Workflow network target must be exact IPv4.")
    except ValueError:
        require(not any(c in target for c in "*/:@"), "Workflow target cannot expand to other hosts.")
    stages = policy["stages"]
    require(isinstance(stages, list) and 1 <= len(stages) <= len(ORDER) and
            all(isinstance(s, str) for s in stages) and len(set(stages)) == len(stages) and
            set(stages) <= set(ORDER) and
            type(policy["online_research"]) is bool, "Choose unique approved workflow stages.")
    enabled = set(stages)
    if "service_scan" in enabled:
        require("network" in cfg and [x["ip"] for x in cfg["network"]["targets"]] == [target],
                "Workflow service scan requires one exact matching network target.")
    if "service_research" in enabled:
        require("service_scan" in enabled and policy["online_research"],
                "Public service research requires a service scan and explicit online approval.")
    if "static" in enabled:
        require(cfg["repos"], "Workflow static stage needs approved repositories.")
    if "api_test" in enabled:
        require("dynamic" in cfg and urlsplit(cfg["dynamic"]["base_url"]).hostname == target,
                "Workflow API origin must match the exact target.")
    if "api_auto" in enabled:
        require("autonomous" in cfg and "dynamic" in cfg and
                urlsplit(cfg["dynamic"]["base_url"]).hostname == target,
                "Automatic API review needs an approved OpenAPI policy and exact target.")
        require("api_test" not in enabled,
                "Choose either automatic OpenAPI review or explicit API cases to avoid duplicate requests.")
    if "web_check" in enabled:
        require("web_live" in cfg and urlsplit(cfg["web_live"]["origin"]).hostname == target,
                "Workflow web origin must match the exact target.")
    if "web_discover" in enabled:
        require("discovery" in cfg and "web_live" in cfg and
                urlsplit(cfg["web_live"]["origin"]).hostname == target,
                "Workflow discovery requires approved exact seeds and a matching web origin.")
        if "web_check" in enabled:
            require(len(cfg["discovery"]["seed_paths"]) <= cfg["web_live"]["max_requests"],
                    "Live request budget must cover approved discovery seeds.")
    if "web_import" in enabled:
        require("web" in cfg and cfg["web"]["hosts"] == [target],
                "Workflow web import requires one exact matching web host.")
    if "service_scan" in enabled:
        ports = cfg["network"]["targets"][0]["ports"]
        for stage, origin in (("api_auto", cfg.get("dynamic", {}).get("base_url")),
                              ("api_test", cfg.get("dynamic", {}).get("base_url")),
                              ("web_check", cfg.get("web_live", {}).get("origin")),
                              ("web_discover", cfg.get("web_live", {}).get("origin"))):
            if stage in enabled:
                uri = urlsplit(origin)
                port = uri.port or (443 if uri.scheme == "https" else 80)
                require(port in ports, "Live workflow origin port must be in the approved TCP inventory.")


def _source(path):
    if path is None:
        return None
    _, digest = web_methodology.read_lines(path)
    return {"path": str(Path(path).resolve()), "sha256": digest}


def plan(cfg, target=None, urls=None, nuclei=None, zap=None, *, sqlmap=None, header_har=None):
    authorized(cfg)
    require("workflow" in cfg, "Add an approved workflow policy.")
    validate_config(cfg)
    expected = cfg["workflow"]["target"]
    require(target is None or target == expected, "Target does not match the authorized workflow.")
    sources = {"urls": _source(urls), "nuclei": _source(nuclei), "zap": _source(zap)}
    for name, path in (("sqlmap", sqlmap), ("header_har", header_har)):
        if path:
            require("web_import" in cfg["workflow"]["stages"], "Approve web_import for this evidence.")
            sources[name] = _source(path)
    selected, skipped = [], []
    enabled = set(cfg["workflow"]["stages"])
    require(not ("web_discover" in enabled and sources["urls"]),
            "Choose either approved link discovery or an operator-supplied URL list.")
    for stage in ORDER:
        if stage not in enabled:
            skipped.append({"id": stage, "reason": "Stage omitted from the approved workflow policy."})
            continue
        if stage == "web_check" and not sources["urls"] and "web_discover" not in enabled:
            skipped.append({"id": stage, "reason": "Approved URL list was not supplied."})
            continue
        if stage == "web_import" and not any(sources.get(name) for _, name in web_evidence.INPUTS):
            skipped.append({"id": stage, "reason": "No operator-supplied Nuclei or ZAP results."})
            continue
        entry = {"id": stage, "tool": TOOLS[stage]}
        if stage == "web_import" and (sqlmap or header_har):
            entry["tool"] = "Scoped evidence review"
            entry["formats"] = [fmt for fmt, name in web_evidence.INPUTS if sources.get(name)]
        if stage == "service_scan":
            entry["limits"] = network_inventory.plan(cfg)
        if stage == "web_check":
            if sources["urls"]:
                proposed = web_check.plan(cfg, urls)
                entry["request_cost"] = proposed["request_cost"]
                entry["selected_routes"] = proposed["selected"]
            else:
                entry["input_from"] = "web_discover"
                entry["request_ceiling"] = cfg["web_live"]["max_requests"]
                entry["selection"] = "Deferred until exact-seed link discovery completes."
        if stage == "web_discover":
            entry["limits"] = web_discovery.plan(cfg)
        if stage == "api_test":
            entry["cases"] = [case["id"] for case in cfg["dynamic"]["cases"]]
            entry["request_cost"] = sum(test_catalog.AUTOMATED.get(case["type"], 0)
                                        for case in cfg["dynamic"]["cases"])
        if stage == "api_auto":
            proposed = autonomous.plan(cfg)
            entry["request_cost"] = proposed["request_cost"]
            entry["selected_checks"] = proposed["selected"]
            entry["skipped_operations"] = proposed["skipped"]
            entry["spec_sha256"] = proposed["spec_sha256"]
        if stage == "service_research":
            entry["input_from"] = "service_scan"
            entry["external_lookup"] = "public CPE only"
        if stage == "web_import" and ("api_auto" in enabled or "api_test" in enabled):
            entry["input_from"] = "api_auto" if "api_auto" in enabled else "api_test"
        selected.append(entry)
    require(selected, "No approved workflow stage has the required input.")
    http_ceiling = sum(stage.get("request_cost", stage.get("request_ceiling", 0))
                       + stage.get("limits", {}).get("request_cost", 0)
                       for stage in selected)
    return {"target": expected, "selected": selected, "skipped": skipped,
            "http_request_ceiling": http_ceiling,
            "inputs": {name: ({"sha256": value["sha256"]} if value else None)
                       for name, value in sources.items()},
            "online_research": cfg["workflow"]["online_research"],
            "notes": ["Application-owned stage order; imported files and scanner output are data.",
                      "A service port can gate a separately approved web/API stage but cannot expand its scope.",
                      "Discovered links are data; only exact approved web paths can be checked."]}, sources


def _origin_port(value):
    uri = urlsplit(value)
    return uri.port or (443 if uri.scheme == "https" else 80)


def _port_open(report, target, port):
    return any(row["ip"] == target and row["port"] == port and row["state"] == "open"
               for row in report.get("network_services", []))


def _links(cfg, findings, auto_plan=None):
    cases = {case["id"]: case.get("path", case.get("write_path"))
             for case in cfg.get("dynamic", {}).get("cases", [])}
    cases.update({case["id"]: case["path"] for case in (auto_plan or {}).get("selected", [])})
    host = urlsplit(cfg.get("dynamic", {}).get("base_url", "")).hostname
    grouped = {}
    for finding in findings:
        route = None
        if finding["repo"] in {"web", "web-live"}:
            route = finding["path"]
        elif finding["repo"] == "dynamic" and finding["path"].startswith("api/"):
            case_id = finding["path"].removeprefix("api/")
            if case_id in cases and host:
                route = host + cases[case_id]
        if route:
            grouped.setdefault(route, []).append(finding)
    return [{"route": route, "relation": "same approved route; separate observations",
             "finding_ids": [f["finding_id"] for f in items],
             "evidence_refs": sorted({e["id"] for f in items for e in f.get("evidence", [])})}
            for route, items in sorted(grouped.items()) if len({f["repo"] for f in items}) > 1]


def _checkpoint(db, jid, seq, result):
    with db:
        db.execute("UPDATE tasks SET result=? WHERE job=? AND seq=?",
                   (json.dumps(result), jid, seq))
        jobs.event(db, jid, result["id"] + ": " + result["status"] + ".")


def _child(db, jid, seq, scope_path, stage):
    row = db.execute("SELECT meta FROM tasks WHERE job=? AND seq=?", (jid, seq)).fetchone()
    meta = json.loads(row[0])
    if not meta.get("child_job"):
        meta["child_job"] = jobs.create(db, scope_path)
        with db:
            db.execute("UPDATE tasks SET meta=? WHERE job=? AND seq=?", (json.dumps(meta), jid, seq))
            jobs.event(db, jid, stage + " child job created.")
    return meta["child_job"]


def _completed(db, jid):
    return {json.loads(row["meta"])["id"]: json.loads(row["result"])
            for row in db.execute("SELECT meta,result FROM tasks WHERE job=? AND result IS NOT NULL", (jid,))}


def _aggregate(db, cfg, signature, jid, planned):
    completed = _completed(db, jid)
    findings, inventory, notes, stages = {}, {"scanned": [], "skipped": []}, [], []
    scanners, services, counts, input_counts, checks = {}, [], {}, {}, []
    discovered, candidates, web_plan, auto_plan, auto_report = [], [], None, None, None
    requests = files = 0
    for entry in planned["selected"]:
        stage, result = entry["id"], completed[entry["id"]]
        stages.append(result.copy())
        if result["status"] != "completed":
            inventory["skipped"].append({"repo": "workflow", "path": stage,
                                          "reason": result["reason"]})
            continue
        child = jobs.report_for(db, result["job"])
        require(child["scope_sha256"] == signature, "Child report belongs to another scope version.")
        for finding in child["findings"]:
            findings.setdefault(finding["finding_id"], finding)
        for label in ("scanned", "skipped"):
            if stage == "service_research" and label == "scanned":
                continue  # The source inventory is already represented by service_scan.
            inventory[label].extend(child.get("inventory", {}).get(label, []))
        notes.extend(stage + ": " + note for note in child.get("notes", []))
        scanners.update(child.get("scanners", {}))
        if stage == "service_scan":
            services.extend(child.get("network_services", []))
        if stage == "web_discover":
            discovered.extend(child.get("discovered_routes", []))
            candidates.extend(child.get("discovery_candidates", []))
        if stage == "web_check":
            web_plan = child.get("web_plan")
        if stage == "api_auto":
            auto_plan = child.get("autonomous_plan")
            auto_report = child
        checks.extend(child.get("checks", []))
        counts[stage] = len(child["findings"])
        input_counts[stage] = child.get("source_counts", {})
        stages[-1]["findings"] = counts[stage]
        stages[-1]["requests"] = child.get("requests", 0)
        if stage == "web_check":
            for reason, count in child.get("source_counts", {}).items():
                if reason in {"out_of_scope", "invalid"} and count:
                    inventory["skipped"].append({"repo": "workflow",
                        "path": "approved URL list/" + reason,
                        "reason": str(count) + " input URL(s) excluded: " + reason.replace("_", " ") + "."})
        if stage != "service_research":
            files += child.get("files", 0)
        requests += child.get("requests", 0)
    for item in planned["skipped"]:
        inventory["skipped"].append({"repo": "workflow", "path": item["id"],
                                      "reason": item["reason"]})
    row = jobs.job(db, jid)
    report = {"version": "2.3.0", "job": jid,
              "authorization": redact(cfg["authorization"]["reference"]),
              "started": row["created"], "finished": jobs.now(),
              "policy": jobs.digest(json.dumps([cfg["workflow"], planned], sort_keys=True).encode()),
              "scope_sha256": signature, "scanners": scanners, "files": files,
              "inventory": inventory, "notes": notes,
              "source_counts": {"stage_findings": counts, "stage_inputs": input_counts},
              "requests": requests,
              "checks": checks,
              "workflow_plan": planned, "workflow_stages": stages,
              "workflow_links": _links(cfg, list(findings.values()), auto_plan),
              "findings": list(findings.values())}
    if "web_discover" in completed and completed["web_discover"]["status"] == "completed":
        report["discovered_routes"] = discovered
        report["discovery_candidates"] = candidates
    if web_plan:
        report["web_plan"] = web_plan
    if auto_plan:
        report["autonomous_plan"] = auto_plan
        policy = cfg["autonomous"]
        report["risk_map"] = risk_map.build(cfg, policy["repo"], policy["openapi_file"],
                                            auto_report, signature)
    if "service_scan" in completed and completed["service_scan"]["status"] == "completed":
        report["network_services"] = services
    return report


def run(db, state, scope_path, target=None, urls=None, nuclei=None, zap=None,
        jid=None, resume=False, *, sqlmap=None, header_har=None):
    cfg, signature = load_scope(scope_path)
    require("workflow" in cfg, "Add an approved workflow policy.")
    if jid is None:
        planned, sources = plan(cfg, target, urls, nuclei, zap, sqlmap=sqlmap, header_har=header_har)
        jid = jobs.create(db, scope_path)
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS workflow_inputs(job TEXT PRIMARY KEY, meta TEXT NOT NULL)")
            db.execute("INSERT INTO workflow_inputs VALUES(?,?)",
                       (jid, json.dumps({"plan": planned, "sources": sources})))
            db.execute("INSERT INTO job_versions VALUES(?,?)", (jid, ENGINE))
            for seq, entry in enumerate(planned["selected"]):
                db.execute("INSERT INTO tasks(job,seq,meta) VALUES(?,?,?)",
                           (jid, seq, json.dumps({"id": entry["id"], "child_job": None})))
            db.execute("UPDATE jobs SET planned=1,hash=? WHERE id=?", (signature, jid))
    try:
        with jobs.lock(state, jid):
            row = jobs.job(db, jid)
            require(row["status"] in {"queued", "running", "interrupted", "paused"},
                    "Workflow is terminal. Start a fresh job.")
            engine = db.execute("SELECT engine FROM job_versions WHERE job=?", (jid,)).fetchone()
            require(engine and engine[0] == ENGINE and row["hash"] == signature,
                    "Workflow scope or engine changed. Start a fresh job.")
            saved = db.execute("SELECT meta FROM workflow_inputs WHERE job=?", (jid,)).fetchone()
            require(saved is not None, "Workflow inputs are missing.")
            saved = json.loads(saved[0])
            source = saved["sources"]
            for name, item in source.items():
                require(not item or _source(item["path"]) == item,
                        name + " input changed. Start a fresh job.")
            planned, _ = plan(cfg, saved["plan"]["target"],
                              **{name: item["path"] for name, item in source.items() if item})
            require(planned == saved["plan"], "Workflow plan changed. Start a fresh job.")
            prior_stages = _completed(db, jid)
            if prior_stages.get("web_discover", {}).get("status") == "completed":
                discovered_job = prior_stages["web_discover"]["job"]
                require(web_methodology.read_lines(
                    web_discovery.snapshot_path(state, discovered_job))[1] ==
                    jobs.report_for(db, discovered_job)["approved_url_list_sha256"],
                    "Discovered URL snapshot changed. Start a fresh workflow.")
            with db:
                db.execute("UPDATE jobs SET status='running',stop=?,reason=NULL WHERE id=?",
                           (0 if resume else row["stop"], jid))
                jobs.event(db, jid, "Approved workflow started or resumed.")
            deadline = time.monotonic() + cfg["limits"]["job_seconds"]

            def guard():
                authorized(cfg)
                require(jobs.digest(Path(scope_path).read_bytes()) == signature,
                        "Workflow scope changed or authorization revoked.")
                if jobs.job(db, jid)["stop"]:
                    raise jobs.Paused("Stopped by operator. Completed stages retained.")
                require(time.monotonic() < deadline, "Workflow deadline exceeded.")

            for seq, entry in enumerate(planned["selected"]):
                guard()
                stage = entry["id"]
                task = db.execute("SELECT result FROM tasks WHERE job=? AND seq=?", (jid, seq)).fetchone()
                if task[0] is not None:
                    continue
                done = _completed(db, jid)
                if stage in {"api_auto", "api_test", "web_discover", "web_check"} and "service_scan" in done:
                    origin = (cfg["dynamic"]["base_url"] if stage in {"api_auto", "api_test"}
                              else cfg["web_live"]["origin"])
                    service = jobs.report_for(db, done["service_scan"]["job"])
                    if not _port_open(service, planned["target"], _origin_port(origin)):
                        _checkpoint(db, jid, seq, {"id": stage, "tool": TOOLS[stage],
                                                "status": "skipped", "job": None,
                                                "reason": "Approved origin port was not observed open by Nmap."})
                        continue
                if stage == "web_check" and source["urls"] is None and (
                    done["web_discover"]["status"] != "completed"):
                    _checkpoint(db, jid, seq, {"id": stage, "tool": TOOLS[stage],
                                            "status": "skipped", "job": None,
                                            "reason": "Link discovery did not complete an approved URL snapshot."})
                    continue
                if stage in {"service_scan", "static", "api_auto", "api_test", "web_discover", "web_check"}:
                    urls_path = None
                    if stage == "web_check":
                        if source["urls"]:
                            urls_path = source["urls"]["path"]
                        else:
                            discovered_job = done["web_discover"]["job"]
                            urls_path = web_discovery.snapshot_path(state, discovered_job)
                            discovery_report = jobs.report_for(db, discovered_job)
                            require(web_methodology.read_lines(urls_path)[1] ==
                                    discovery_report["approved_url_list_sha256"],
                                    "Discovered URL snapshot changed. Start a fresh workflow.")
                    child = _child(db, jid, seq, scope_path, stage)
                    child_status = jobs.status(db, child)["status"]
                    require(child_status != "failed", stage + " child failed; start a fresh workflow.")
                    if child_status != "completed":
                        if stage == "service_scan":
                            network_inventory.run(db, state, scope_path, jid=child,
                                                  resume=child_status != "queued")
                        elif stage == "static":
                            jobs.run(db, state, child, resume=child_status != "queued")
                        elif stage == "api_test":
                            dynamic.run(db, state, scope_path, jid=child,
                                        resume=child_status != "queued")
                        elif stage == "api_auto":
                            autonomous.run(db, state, scope_path, jid=child,
                                           resume=child_status != "queued")
                        elif stage == "web_discover":
                            web_discovery.run(db, state, scope_path, jid=child,
                                              resume=child_status != "queued")
                        else:
                            web_check.run(db, state, scope_path, urls_path,
                                          jid=child, resume=child_status != "queued")
                    state_name = jobs.job(db, child)["status"]
                    if state_name == "paused":
                        raise jobs.Paused(stage + " child paused; completed stages retained.")
                    require(state_name == "completed", stage + " child did not complete.")
                elif stage == "service_research":
                    child = service_advisories.run(db, state, done["service_scan"]["job"], online=True)
                else:
                    imported = [(kind, source[name]["path"]) for kind, name in web_evidence.INPUTS
                                if source.get(name)]
                    api_stage = "api_auto" if "api_auto" in done else "api_test"
                    api = jobs.report_for(db, done[api_stage]["job"]) if (
                        api_stage in done and done[api_stage]["status"] == "completed") else None
                    hashes = {kind: source[name]["sha256"] for kind, name in web_evidence.INPUTS
                              if source.get(name)}
                    child = web_evidence.run(db, state, scope_path, imported, api, expected_hashes=hashes)
                guard()
                _checkpoint(db, jid, seq, {"id": stage, "tool": entry["tool"],
                                            "status": "completed", "job": child})
            guard()
            report = _aggregate(db, cfg, signature, jid, planned)
            for fmt in ("md", "json", "sarif"):
                reports.save(state / "reports" / jid / ("report." + fmt), reports.render(report, fmt))
            with db:
                db.execute("UPDATE jobs SET status='completed',report=?,reason=NULL WHERE id=?",
                           (json.dumps(report), jid))
                jobs.event(db, jid, "Workflow completed; unified reports available.")
            return jid
    except jobs.Paused as error:
        with db:
            db.execute("UPDATE jobs SET status='paused',reason=? WHERE id=?", (str(error), jid))
            jobs.event(db, jid, str(error))
        raise
    except KeyboardInterrupt:
        with db:
            db.execute("UPDATE jobs SET status='interrupted',reason=? WHERE id=?",
                       ("Interrupted; completed stages retained.", jid))
            jobs.event(db, jid, "Workflow interrupted.")
        raise AuditError("Workflow interrupted.") from None
    except (AuditError, OSError) as error:
        message = str(error) if isinstance(error, AuditError) else "Workflow input or state unavailable."
        paused_child = any(jobs.job(db, child)["status"] == "paused" for task in
                           db.execute("SELECT meta FROM tasks WHERE job=? AND result IS NULL", (jid,))
                           if (child := json.loads(task["meta"]).get("child_job")))
        with db:
            db.execute("UPDATE jobs SET status=?,reason=? WHERE id=?",
                       ("paused" if paused_child else "failed", message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None
