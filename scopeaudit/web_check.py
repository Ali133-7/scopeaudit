"""Scoped, read-only web observations from an operator-supplied URL inventory."""
import hashlib
import html
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import dynamic, evidence, jobs, network, reports, research, triage, web_methodology
from .scope import AuditError, Temporary, authorized, load_scope, redact, require

ENGINE = "1.8.0-web-check"
SENSITIVE = ("token", "secret", "password", "passwd", "session", "api_key", "apikey",
             "auth", "otp", "code", "credential")


def validate_config(cfg):
    policy = cfg["web_live"]
    require(isinstance(policy, dict) and
            {"origin", "paths", "required_headers", "max_requests", "min_interval_ms",
             "reflect_queries"} <= set(policy) <=
            {"origin", "paths", "required_headers", "max_requests", "min_interval_ms",
             "reflect_queries", "token_env", "allow_http"}, "Invalid live web policy.")
    require("web" in cfg, "Live web review requires an approved web inventory policy.")
    uri = urllib.parse.urlsplit(policy["origin"])
    loopback = uri.hostname in {"localhost", "127.0.0.1"}
    public_http = uri.scheme == "http" and not loopback
    require(type(policy.get("allow_http", False)) is bool and
            (not policy.get("allow_http") or public_http and
             uri.port in (None, 80) and "token_env" not in policy),
            "Plain HTTP requires explicit opt-in without credentials on standard port 80.")
    require(uri.hostname in cfg["web"]["hosts"] and not uri.username and not uri.password and
            not uri.path.strip("/") and not uri.query and not uri.fragment and
            (uri.scheme == "https" or uri.scheme == "http" and
             (loopback or policy.get("allow_http", False))) and
            (uri.port is None or 1 <= uri.port <= 65535),
            "Use an exact approved HTTPS origin, local loopback, or explicitly approved public HTTP.")
    paths = policy["paths"]
    require(isinstance(paths, list) and 1 <= len(paths) <= 30 and len(set(paths)) == len(paths),
            "Choose 1–30 exact live web paths.")
    for route in paths:
        dynamic.path(route)
        require("{" not in route and "}" not in route and redact(route) == route and
                any(p == "/" or route == p.rstrip("/") or route.startswith(p.rstrip("/") + "/")
                    for p in cfg["web"]["path_prefixes"]), "Live path outside approved web scope.")
    headers = policy["required_headers"]
    require(isinstance(headers, list) and 1 <= len(headers) <= 8 and
            len(set(headers)) == len(headers) and set(headers) <= dynamic.SAFE_HEADERS,
            "Choose approved security-header names.")
    require(type(policy["max_requests"]) is int and 1 <= policy["max_requests"] <= 50 and
            type(policy["min_interval_ms"]) is int and 500 <= policy["min_interval_ms"] <= 5000 and
            type(policy["reflect_queries"]) is bool, "Invalid live request budget or interval.")
    if "token_env" in policy:
        require(isinstance(policy["token_env"], str) and
                dynamic.ENV.fullmatch(policy["token_env"]), "Invalid test credential reference.")


def plan(cfg, urls_path):
    authorized(cfg)
    validate_config(cfg)
    inventory = web_methodology.inventory(cfg, urls_path)
    policy = cfg["web_live"]
    host = urllib.parse.urlsplit(policy["origin"]).hostname
    selected, skipped = [], []
    for row in inventory["routes"]:
        if (row["host"] != host or row["path"] not in policy["paths"] or
                web_methodology.origin_key(row["origin"]) !=
                web_methodology.origin_key(policy["origin"])):
            skipped.append({"repo": "web-live", "path": row["host"] + row["path"],
                            "reason": "Route outside exact live allowlist."})
            continue
        params = []
        if policy["reflect_queries"]:
            for name in row["parameters"]:
                if any(word in name.lower() for word in SENSITIVE):
                    skipped.append({"repo": "web-live", "path": row["host"] + row["path"],
                                    "reason": "Sensitive query parameter excluded from reflection review."})
                elif len(params) < 2:
                    params.append(name)
                else:
                    skipped.append({"repo": "web-live", "path": row["host"] + row["path"],
                                    "reason": "Per-route query review limit reached."})
        ident = "web_" + hashlib.sha256(json.dumps(
            [row["host"], row["path"], row["parameters"]]).encode()).hexdigest()[:16]
        selected.append({"id": ident, "host": row["host"], "path": row["path"],
                         "parameters": params, "request_cost": 1 + len(params)})
    require(selected and len(selected) <= 30, "No bounded live web routes selected.")
    cost = sum(row["request_cost"] for row in selected)
    require(cost <= policy["max_requests"], "Live request budget cannot cover selected routes.")
    return {"selected": selected, "skipped": skipped, "source_counts": inventory["counts"],
            "source_sha256": inventory["source_sha256"], "request_cost": cost,
            "max_requests": policy["max_requests"], "min_interval_ms": policy["min_interval_ms"],
            "origin": policy["origin"]}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def execute(cfg, planned):
    policy = cfg["web_live"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    token = None
    if "token_env" in policy:
        token = os.getenv(policy["token_env"])
        require(token and "\r" not in token and "\n" not in token,
                "Missing approved test credential in environment.")
    checks, findings = [], []
    budget = policy["max_requests"]
    last_request = None

    def call(route, query=None):
        nonlocal budget, last_request
        authorized(cfg)
        require(budget > 0, "Approved live request limit exceeded.")
        budget -= 1
        target = policy["origin"].rstrip("/") + route
        if query:
            target += "?" + urllib.parse.urlencode(query)
        headers = {"Accept": "text/html, application/json", "User-Agent": "ScopeAudit/1.8"}
        if token:
            headers["Authorization"] = "Bearer " + token
        delay = policy["min_interval_ms"] / 1000
        if last_request is not None:
            remaining = delay - (time.monotonic() - last_request)
            if remaining > 0:
                time.sleep(remaining)
                authorized(cfg)
        last_request = time.monotonic()
        request = urllib.request.Request(target, headers=headers, method="GET")
        try:
            with opener.open(request, timeout=10) as response:
                result = (response.status, response.headers.get("Content-Type", ""),
                          response.read(65537),
                          {k.lower(): v for k, v in response.headers.items()})
        except urllib.error.HTTPError as error:
            result = (error.code, error.headers.get("Content-Type", ""),
                      error.read(65537), {k.lower(): v for k, v in error.headers.items()})
        except urllib.error.URLError as error:
            if isinstance(error.reason, ssl.SSLCertVerificationError):
                raise AuditError("Approved origin TLS certificate validation failed.") from None
            raise Temporary("Approved live web origin temporarily unreachable. Check target connectivity before resuming.") from None
        except OSError:
            raise Temporary("Approved live web origin temporarily unreachable. Check target connectivity before resuming.") from None
        require(len(result[2]) <= 65536, "Live web response exceeds 64 KiB.")
        status, _, data, response_headers = result
        challenge = (response_headers.get("cf-mitigated", "").lower() == "challenge" or
                     b"captcha" in data[:2048].lower() or
                     b"verify you are human" in data[:2048].lower())
        require(not (status in {403, 429} or status >= 500 or 300 <= status < 400 or
                     status == 401 and token is not None or challenge),
                "Protection or service-limit response received; audit stopped without retry.")
        return result

    def finding(rule, case, reason, fix, severity, facts, ref, parameter=None):
        path = case["host"] + case["path"]
        asvs = ["v5.0.0-1.2.1"] if rule == "WEB-HTML-REFLECTION" else []
        references = ([{"id": "ASVS-5.0.0-1.2.1", "source": "OWASP ASVS 5.0.0 mapping",
                        "url": research.ASVS, "retrieved": None, "affected": [], "fixed": []}]
                      if asvs else [])
        return {"repo": "web-live", "path": path, "line": None, "rule": rule,
                "detail": parameter or "", "severity": severity, "confidence": "low",
                "reason": reason, "fix": fix, "asvs": asvs, "tools": ["ScopeAudit web"],
                "model": None, "anchor": evidence.key(rule, path, parameter or ""),
                "references": references,
                "evidence": [{"id": ref, "tool": "ScopeAudit web", "rule_id": rule,
                              "file": path, "line": None, "source_file": "approved URL list",
                              "source_sha256": planned["source_sha256"], "facts": facts}]}

    for case in planned["selected"]:
        response = call(case["path"])
        status, content_type, data, headers = response
        missing = sorted(set(policy["required_headers"]) - set(headers)) if status == 200 else []
        facts = {"response_status": status, "content_type": content_type.split(";")[0].lower()[:80],
                 "required_headers": sorted(policy["required_headers"]), "missing_headers": missing}
        ref = "web-http-" + evidence.key(case["id"], facts)[:24]
        check_status = "failed" if status == 200 and missing else "passed" if status == 200 else "needs_review"
        checks.append({"id": case["id"], "type": "web_baseline", "status": check_status,
                       "reason": "Declared header names missing." if missing else
                                 "Route observed; check response status and policy applicability.",
                       "evidence_id": ref, "facts": facts})
        if missing:
            findings.append(finding("WEB-MISSING-HEADERS", case,
                "Declared security header names missing: " + ", ".join(missing) + ".",
                "Configure applicable response headers and verify their values for this route.",
                "low", facts, ref))
        for parameter in case["parameters"]:
            if status != 200:
                checks.append({"id": case["id"] + "_" + parameter, "type": "web_reflection",
                               "status": "needs_review",
                               "reason": "Baseline did not return HTTP 200; no reflection request sent.",
                               "evidence_id": None,
                               "facts": {"baseline_status": status, "parameter": parameter}})
                continue
            marker = "sa-" + uuid.uuid4().hex[:16]
            probe = '<sa-probe data-id="' + marker + '"></sa-probe>'
            reflected = call(case["path"], {parameter: probe})
            html_body = "text/html" in reflected[1].lower()
            raw = reflected[0] == 200 and html_body and probe.encode() in reflected[2]
            encoded = reflected[0] == 200 and html_body and html.escape(probe).encode() in reflected[2]
            observations = {"response_status": reflected[0], "html_content_type": html_body,
                            "parameter": parameter, "raw_markup": raw, "encoded_markup": encoded}
            reflection_ref = "web-http-" + evidence.key(case["id"], parameter, observations)[:24]
            verdict = "failed" if raw else "passed" if encoded else "needs_review"
            checks.append({"id": case["id"] + "_" + parameter, "type": "web_reflection",
                           "status": verdict,
                           "reason": ("Inert markup appeared raw in HTML; inspect browser context."
                                      if raw else "Inert markup was encoded." if encoded else
                                      "No conclusive reflection observation."),
                           "evidence_id": reflection_ref, "facts": observations})
            if raw:
                findings.append(finding("WEB-HTML-REFLECTION", case,
                    "Inert markup appeared raw in the approved HTML response; this is an injection lead.",
                    "Apply context-aware output encoding and confirm behavior in an approved browser.",
                    "medium", observations, reflection_ref, parameter))
    return checks, reports.normalized(findings), policy["max_requests"] - budget


def run(db, state, scope_path, urls_path=None, jid=None, resume=False):
    cfg, signature = load_scope(scope_path)
    require("web_live" in cfg, "Add an approved live web policy.")
    if jid is None:
        require(urls_path, "Select an operator-supplied URL list.")
        jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            row = jobs.job(db, jid)
            require(row["status"] in {"queued", "running", "interrupted", "paused"},
                    "Live web job is terminal. Start a fresh job.")
            engine = db.execute("SELECT engine FROM job_versions WHERE job=?", (jid,)).fetchone()
            require(engine is None or engine[0] == ENGINE, "Job belongs to another scanner.")
            require(row["hash"] in (None, signature), "Live web scope changed. Start a fresh job.")
            prior = db.execute("SELECT meta FROM tasks WHERE job=? AND seq=0", (jid,)).fetchone()
            if prior:
                meta = json.loads(prior["meta"])
                require(urls_path is None or str(Path(urls_path).resolve()) == meta["urls_path"],
                        "Resume must use the original URL evidence.")
                urls_path = meta["urls_path"]
            planned = plan(cfg, urls_path)
            if prior:
                require(planned["source_sha256"] == meta["source_sha256"],
                        "URL evidence changed. Start a fresh job.")
            else:
                with db:
                    db.execute("INSERT INTO tasks(job,seq,meta) VALUES(?,?,?)",
                               (jid, 0, json.dumps({"urls_path": str(Path(urls_path).resolve()),
                                                    "source_sha256": planned["source_sha256"]})))
            with db:
                db.execute("INSERT OR IGNORE INTO job_versions VALUES(?,?)", (jid, ENGINE))
                db.execute("UPDATE jobs SET status='running',hash=?,stop=?,reason=NULL WHERE id=?",
                           (signature, 0 if resume else row["stop"], jid))
                jobs.event(db, jid, "Approved live web review started.")
            deadline = time.monotonic() + cfg["limits"]["job_seconds"]

            def guard():
                authorized(cfg)
                require(jobs.digest(Path(scope_path).read_bytes()) == signature,
                        "Live web scope changed or was revoked.")
                if jobs.job(db, jid)["stop"]:
                    raise jobs.Paused("Stopped by operator. Resume repeats approved checks.")
                require(time.monotonic() < deadline, "Live web job deadline exceeded.")

            guard()
            checks, findings, count = jobs.bounded(execute, (cfg, planned), guard,
                min(cfg["limits"]["task_seconds"], max(1, deadline - time.monotonic())))
            guard()
            current_sha = web_methodology.read_lines(urls_path)[1]
            require(current_sha == planned["source_sha256"],
                    "URL evidence changed during live web review.")
            report = {"version": "1.8.0", "job": jid,
                      "authorization": redact(cfg["authorization"]["reference"]),
                      "started": row["created"], "finished": datetime.now(timezone.utc).isoformat(),
                      "policy": jobs.digest(json.dumps(
                          [cfg["web"], cfg["web_live"], planned["source_sha256"]], sort_keys=True).encode()),
                      "scope_sha256": signature, "scanners": {"web": ENGINE}, "files": 1,
                      "inventory": {"scanned": [{"repo": "web-live", "path": "approved URL list",
                          "sha256": planned["source_sha256"]}], "skipped": planned["skipped"]},
                      "source_counts": planned["source_counts"],
                      "notes": ["Findings are leads on approved read-only requests; browser and business context require review."],
                      "requests": count, "checks": checks, "findings": findings,
                      "web_plan": {k: v for k, v in planned.items() if k != "selected"} |
                                  {"selected": planned["selected"]}}
            llm = cfg.get("provider", {"name": "none"})
            for finding_row in report["findings"]:
                if llm["name"] == "none":
                    break
                guard()
                remaining = min(llm.get("timeout_seconds", 20) + 4,
                                deadline - time.monotonic() - 3)
                if remaining < 1:
                    report["notes"].append("Model time budget exhausted. Human review required.")
                    break
                try:
                    finding_row["model"] = jobs.bounded(network.explain,
                        (llm, finding_row, None), guard, remaining)
                    finding_row["triage_state"], finding_row["triage_note"] = triage.review(finding_row)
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
                jobs.event(db, jid, "Read-only web review completed.")
            return jid
    except jobs.Paused as error:
        with db:
            db.execute("UPDATE jobs SET status='paused',reason=? WHERE id=?", (str(error), jid))
            jobs.event(db, jid, str(error))
        raise
    except (AuditError, OSError) as error:
        message = str(error) if isinstance(error, AuditError) else "Approved input or state unavailable."
        status = "paused" if (isinstance(error, Temporary) or
                              "Protection or service-limit response" in message or
                              "URL evidence changed" in message) else "failed"
        with db:
            db.execute("UPDATE jobs SET status=?,reason=? WHERE id=?", (status, message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None
    except KeyboardInterrupt:
        with db:
            db.execute("UPDATE jobs SET status='interrupted',reason=? WHERE id=?",
                       ("Interrupted; resume repeats approved checks.", jid))
            jobs.event(db, jid, "Read-only web review interrupted.")
        raise
