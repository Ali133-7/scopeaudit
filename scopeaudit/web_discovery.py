"""Bounded, exact-seed link intake for an approved live web workflow."""
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

from . import jobs, reports, web_check, web_methodology
from .scope import AuditError, Temporary, authorized, load_scope, redact, require

ENGINE = "2.1.0-web-discovery"


def validate_config(cfg):
    policy = cfg["discovery"]
    require(isinstance(policy, dict) and set(policy) == {
        "seed_paths", "max_requests", "max_links", "min_interval_ms"},
        "Invalid web discovery policy.")
    require("web_live" in cfg and "web" in cfg,
            "Link discovery requires approved live web and host policies.")
    origin = urllib.parse.urlsplit(cfg["web_live"]["origin"])
    require((origin.scheme == "https" and origin.port in (None, 443)) or
            (origin.scheme == "http" and origin.hostname in {"localhost", "127.0.0.1"}) or
            (origin.scheme == "http" and origin.port in (None, 80) and
             cfg["web_live"].get("allow_http") is True and
             "token_env" not in cfg["web_live"]),
            "Discovery requires standard HTTPS, HTTP loopback, or approved credential-free HTTP.")
    seeds = policy["seed_paths"]
    require(isinstance(seeds, list) and 1 <= len(seeds) <= 10 and
            all(isinstance(s, str) for s in seeds) and len(set(seeds)) == len(seeds) and
            set(seeds) <= set(cfg["web_live"]["paths"]),
            "Discovery seeds must be exact approved live paths.")
    require(type(policy["max_requests"]) is int and
            len(seeds) <= policy["max_requests"] <= 10 and
            type(policy["max_links"]) is int and 1 <= policy["max_links"] <= 100 and
            type(policy["min_interval_ms"]) is int and
            500 <= policy["min_interval_ms"] <= 5000,
            "Invalid discovery request, link or interval limit.")


def plan(cfg):
    authorized(cfg)
    require("discovery" in cfg, "Add an approved discovery policy.")
    validate_config(cfg)
    policy = cfg["discovery"]
    return {"origin": cfg["web_live"]["origin"],
            "seeds": sorted(policy["seed_paths"]),
            "request_cost": len(policy["seed_paths"]),
            "max_requests": policy["max_requests"],
            "max_links_per_seed": policy["max_links"],
            "min_interval_ms": policy["min_interval_ms"],
            "rule": "Only exact seed paths are fetched. Linked routes require a separate exact live allowlist."}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Links(HTMLParser):
    def __init__(self, limit):
        super().__init__(convert_charrefs=True)
        self.limit = limit
        self.values = []
        self.truncated = False
        self.base_href = None

    def handle_starttag(self, tag, attrs):
        if tag == "base" and self.base_href is None:
            for name, value in attrs:
                if name == "href" and value is not None:
                    self.base_href = value
                    break
        if tag.lower() != "a":
            return
        for name, value in attrs:
            if name.lower() == "href" and value:
                if len(self.values) < self.limit:
                    self.values.append(value)
                else:
                    self.truncated = True
                break


def _candidate(cfg, seed, value, base_href=None):
    if len(value) > 2048:
        return None, "invalid"
    origin = cfg["web_live"]["origin"]
    try:
        base = urllib.parse.urljoin(origin.rstrip("/") + seed, base_href or "")
        link = urllib.parse.urljoin(base, value)
        uri = urllib.parse.urlsplit(link)
        if (web_methodology.origin_key(link) != web_methodology.origin_key(origin) or
                uri.username is not None or uri.password is not None):
            return None, "other_origin"
        clean = urllib.parse.urlunsplit((uri.scheme, uri.netloc, uri.path, uri.query, ""))
        route, reason = web_methodology.approved_route(cfg["web"], clean)
    except (ValueError, UnicodeError):
        return None, "invalid"
    if reason:
        return None, reason
    host, path, params = route
    safe = [name for name in params if not any(word in name.lower() for word in web_check.SENSITIVE)]
    stripped = len(params) - len(safe)
    row = {"host": host, "path": path, "parameters": safe,
           "source_seed": seed, "sensitive_parameters_omitted": stripped}
    if path not in cfg["web_live"]["paths"]:
        return row, "needs_approval"
    row["url"] = origin + path + ("?" + urllib.parse.urlencode([(name, "") for name in safe])
                                   if safe else "")
    return row, "approved"


def _fetch(cfg, seed):
    authorized(cfg)
    policy = cfg["web_live"]
    token = None
    if "token_env" in policy:
        token = os.getenv(policy["token_env"])
        require(token and "\r" not in token and "\n" not in token,
                "Missing approved test credential in environment.")
    target = policy["origin"].rstrip("/") + seed
    headers = {"Accept": "text/html", "User-Agent": "ScopeAudit/2.1"}
    if token:
        headers["Authorization"] = "Bearer " + token
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    request = urllib.request.Request(target, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=10) as response:
            status, kind, data, response_headers = (
                response.status, response.headers.get("Content-Type", ""),
                response.read(65537), {k.lower(): v for k, v in response.headers.items()})
    except urllib.error.HTTPError as error:
        status, kind, data, response_headers = (
            error.code, error.headers.get("Content-Type", ""),
            error.read(65537), {k.lower(): v for k, v in error.headers.items()})
    except urllib.error.URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError):
            raise AuditError("Approved discovery origin TLS certificate validation failed.") from None
        raise Temporary("Approved discovery seed temporarily unreachable. Check target connectivity before resuming.") from None
    except OSError:
        raise Temporary("Approved discovery seed temporarily unreachable. Check target connectivity before resuming.") from None
    require(len(data) <= 65536, "Discovery response exceeds 64 KiB.")
    challenge = (response_headers.get("cf-mitigated", "").lower() == "challenge" or
                 b"captcha" in data[:2048].lower() or
                 b"verify you are human" in data[:2048].lower())
    require(not (status in {403, 429} or status >= 500 or 300 <= status < 400 or
                 status == 401 and token is not None or challenge),
            "Protection or service-limit response received; audit stopped without retry.")
    parsed = _Links(cfg["discovery"]["max_links"])
    if status == 200 and "text/html" in kind.lower():
        parsed.feed(data.decode("utf-8", "replace"))
    approved, candidates = [], []
    counts = {"approved": 0, "needs_approval": 0, "other_origin": 0,
              "out_of_scope": 0, "invalid": 0, "sensitive_parameters_omitted": 0}
    for href in parsed.values:
        row, decision = _candidate(cfg, seed, href, parsed.base_href)
        counts[decision] += 1
        if row:
            counts["sensitive_parameters_omitted"] += row["sensitive_parameters_omitted"]
            if decision == "approved":
                approved.append(row)
            else:
                candidates.append(row)
    body_sha = hashlib.sha256(data).hexdigest()
    evidence_id = "web-discovery-" + jobs.digest(json.dumps(
        [seed, status, body_sha, counts], sort_keys=True).encode())[:24]
    return {"seed": seed, "status": status,
            "content_type": kind.split(";")[0].lower()[:80],
            "response_sha256": body_sha, "evidence_id": evidence_id,
            "links_seen": len(parsed.values), "links_truncated": parsed.truncated,
            "approved": approved, "candidates": candidates, "counts": counts}


def snapshot_path(state, jid):
    return state / "discovery" / jid / "approved-urls.txt"


def _report(db, state, cfg, signature, jid, planned):
    scanned, skipped, checks, approved, candidates = [], [], [], {}, {}
    totals = {"approved": 0, "needs_approval": 0, "other_origin": 0,
              "out_of_scope": 0, "invalid": 0, "sensitive_parameters_omitted": 0}
    for task in db.execute("SELECT result FROM tasks WHERE job=? ORDER BY seq", (jid,)):
        result = json.loads(task[0])
        seed = result["seed"]
        scanned.append({"repo": "web-discovery", "path": seed,
                        "sha256": result["response_sha256"],
                        "evidence_id": result["evidence_id"]})
        checks.append({"id": "discover_" + jobs.digest(seed.encode())[:16],
                       "status": "passed" if result["status"] == 200 else "needs_review",
                       "reason": "Approved seed fetched; links treated as data." if result["status"] == 200
                                 else "Seed response needs review; no links selected.",
                       "evidence_id": result["evidence_id"],
                       "facts": {"response_status": result["status"],
                                 "content_type": result["content_type"],
                                 "links_seen": result["links_seen"],
                                 "links_truncated": result["links_truncated"]}})
        for key, value in result["counts"].items():
            totals[key] += value
        for row in result["approved"]:
            approved.setdefault(row["url"], row)
        for row in result["candidates"]:
            candidates.setdefault((row["host"], row["path"]), row)
    origin = cfg["web_live"]["origin"]
    for seed in planned["seeds"]:
        approved.setdefault(origin + seed, {"host": urllib.parse.urlsplit(origin).hostname,
                                            "path": seed, "parameters": [],
                                            "source_seed": seed, "url": origin + seed})
    for row in candidates.values():
        skipped.append({"repo": "web-discovery", "path": row["host"] + row["path"],
                        "reason": "Linked route needs an exact live path approval before HTTP checks."})
    for key in ("other_origin", "out_of_scope", "invalid"):
        if totals[key]:
            skipped.append({"repo": "web-discovery", "path": "links/" + key,
                            "reason": str(totals[key]) + " link(s) excluded: " + key.replace("_", " ") + "."})
    paths = {}
    for row in approved.values():
        paths.setdefault(row["path"], set()).update(row["parameters"])
    urls, budget = [], cfg["web_live"]["max_requests"]
    for path in sorted(paths, key=lambda item: (item not in planned["seeds"], item)):
        if len(urls) >= min(30, cfg["web"]["max_urls"]) or budget == 0:
            skipped.append({"repo": "web-discovery", "path": path,
                            "reason": "Approved route deferred by the live request budget."})
            continue
        params = sorted(paths[path])[:2] if cfg["web_live"]["reflect_queries"] else []
        available = max(0, budget - 1)
        selected_params = params[:available]
        if len(selected_params) < len(params):
            skipped.append({"repo": "web-discovery", "path": path,
                            "reason": "Some query-name checks deferred by the live request budget."})
        url = origin + path + ("?" + urllib.parse.urlencode([(name, "") for name in selected_params])
                               if selected_params else "")
        urls.append(url)
        budget -= 1 + len(selected_params)
    urls.sort()
    payload = "\n".join(urls) + "\n"
    require(len(payload.encode()) <= 1024 * 1024 and urls,
            "Discovered URL snapshot exceeds the approved input limit.")
    digest = hashlib.sha256(payload.encode()).hexdigest()
    reports.save(snapshot_path(state, jid), payload)
    return {"version": "2.1.0", "job": jid,
            "authorization": redact(cfg["authorization"]["reference"]),
            "started": jobs.job(db, jid)["created"],
            "finished": datetime.now(timezone.utc).isoformat(),
            "policy": jobs.digest(json.dumps([cfg["discovery"], cfg["web_live"], cfg["web"]],
                                           sort_keys=True).encode()),
            "scope_sha256": signature, "scanners": {"web-discovery": ENGINE},
            "files": len(planned["seeds"]),
            "inventory": {"scanned": scanned, "skipped": skipped},
            "notes": ["Only exact seeds were fetched; links outside exact live approval were not requested.",
                      "Query values and raw response bodies were discarded."],
            "requests": len(scanned), "checks": checks, "findings": [],
            "source_counts": {**totals, "selected_unique_urls": len(urls)},
            "discovery_plan": planned,
            "discovered_routes": [{k: v for k, v in row.items() if k != "url"}
                                  for row in approved.values()],
            "discovery_candidates": list(candidates.values()),
            "approved_url_list_sha256": digest}


def run(db, state, scope_path, jid=None, resume=False):
    cfg, signature = load_scope(scope_path)
    planned = plan(cfg)
    if jid is None:
        jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            row = jobs.job(db, jid)
            require(row["status"] in {"queued", "running", "interrupted", "paused"},
                    "Discovery job is terminal. Start a fresh job.")
            engine = db.execute("SELECT engine FROM job_versions WHERE job=?", (jid,)).fetchone()
            require(engine is None or engine[0] == ENGINE, "Job belongs to another scanner.")
            require(row["hash"] in (None, signature), "Discovery scope changed.")
            prior = db.execute("SELECT meta FROM tasks WHERE job=? ORDER BY seq", (jid,)).fetchall()
            if prior:
                require([json.loads(item[0])["seed"] for item in prior] == planned["seeds"],
                        "Discovery plan changed. Start a fresh job.")
            with db:
                db.execute("INSERT OR IGNORE INTO job_versions VALUES(?,?)", (jid, ENGINE))
                if not prior:
                    for seq, seed in enumerate(planned["seeds"]):
                        db.execute("INSERT INTO tasks(job,seq,meta) VALUES(?,?,?)",
                                   (jid, seq, json.dumps({"seed": seed})))
                db.execute("UPDATE jobs SET status='running',hash=?,stop=?,reason=NULL WHERE id=?",
                           (signature, 0 if resume else row["stop"], jid))
                jobs.event(db, jid, "Bounded link discovery started.")
            deadline = time.monotonic() + cfg["limits"]["job_seconds"]

            def guard():
                authorized(cfg)
                require(jobs.digest(Path(scope_path).read_bytes()) == signature,
                        "Discovery scope changed or authorization revoked.")
                if jobs.job(db, jid)["stop"]:
                    raise jobs.Paused("Stopped by operator. Completed seeds retained.")
                require(time.monotonic() < deadline, "Discovery deadline exceeded.")

            last_request = None
            for task in db.execute("SELECT seq,meta,result FROM tasks WHERE job=? ORDER BY seq", (jid,)):
                guard()
                if task["result"] is not None:
                    continue
                if last_request is not None:
                    wait = cfg["discovery"]["min_interval_ms"] / 1000 - (time.monotonic() - last_request)
                    if wait > 0:
                        time.sleep(wait)
                        guard()
                last_request = time.monotonic()
                seed = json.loads(task["meta"])["seed"]
                result = jobs.bounded(_fetch, (cfg, seed), guard,
                                      min(cfg["limits"]["task_seconds"],
                                          max(1, deadline - time.monotonic())))
                with db:
                    db.execute("UPDATE tasks SET result=? WHERE job=? AND seq=?",
                               (json.dumps(result), jid, task["seq"]))
                    jobs.event(db, jid, "One approved discovery seed checkpointed.")
            guard()
            report = _report(db, state, cfg, signature, jid, planned)
            guard()
            for fmt in ("md", "json", "sarif"):
                reports.save(state / "reports" / jid / ("report." + fmt), reports.render(report, fmt))
            with db:
                db.execute("UPDATE jobs SET status='completed',report=?,reason=NULL WHERE id=?",
                           (json.dumps(report), jid))
                jobs.event(db, jid, "Scoped link discovery completed.")
            return jid
    except jobs.Paused as error:
        with db:
            db.execute("UPDATE jobs SET status='paused',reason=? WHERE id=?", (str(error), jid))
            jobs.event(db, jid, str(error))
        raise
    except KeyboardInterrupt:
        with db:
            db.execute("UPDATE jobs SET status='interrupted',reason=? WHERE id=?",
                       ("Interrupted; completed seeds retained.", jid))
            jobs.event(db, jid, "Discovery interrupted.")
        raise AuditError("Discovery interrupted.") from None
    except (AuditError, OSError) as error:
        message = str(error) if isinstance(error, AuditError) else "Discovery input or state unavailable."
        status = "paused" if (isinstance(error, Temporary) or
                              "Protection or service-limit response" in message) else "failed"
        with db:
            db.execute("UPDATE jobs SET status=?,reason=? WHERE id=?", (status, message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None
