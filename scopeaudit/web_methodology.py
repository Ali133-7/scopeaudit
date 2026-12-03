"""Offline, scope-filtered URL evidence for multi-stage web review."""
import hashlib
import os
import re
import stat
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .scope import AuditError, authorized, redact, require
from .tool_guidance import TOOLS

HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PARAM = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
ROUTE = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@/-]{0,250}")


def origin_key(value):
    uri = urlsplit(value.strip())
    return uri.scheme, uri.hostname, uri.port or (443 if uri.scheme == "https" else 80)


def validate_config(policy):
    require(isinstance(policy, dict) and set(policy) == {"hosts", "path_prefixes", "max_urls"},
            "Invalid web methodology policy.")
    hosts = policy["hosts"]
    require(isinstance(hosts, list) and 1 <= len(hosts) <= 50 and len(set(hosts)) == len(hosts)
            and all(isinstance(h, str) and HOST.fullmatch(h) and h == h.lower() for h in hosts),
            "Web hosts must be unique exact lowercase names.")
    prefixes = policy["path_prefixes"]
    require(isinstance(prefixes, list) and 1 <= len(prefixes) <= 50
            and all(isinstance(p, str) and ROUTE.fullmatch(p) and ".." not in p.split("/")
                    for p in prefixes), "Invalid approved web path prefix.")
    require(type(policy["max_urls"]) is int and 1 <= policy["max_urls"] <= 5000,
            "Invalid URL evidence limit.")


def read_lines(path):
    target = Path(path)
    try:
        fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 1024 * 1024,
                    "URL evidence must be one regular file of at most 1 MiB.")
            raw = stream.read(1024 * 1024 + 1)
        require(len(raw) <= 1024 * 1024, "URL evidence exceeds 1 MiB.")
        return raw.decode("utf-8").splitlines(), hashlib.sha256(raw).hexdigest()
    except (OSError, UnicodeError):
        raise AuditError("Invalid or unreadable URL evidence file.") from None


def approved_route(policy, value):
    """Return a redacted route or a reason; URL query values never leave this function."""
    if not isinstance(value, str):
        return None, "invalid"
    try:
        uri = urlsplit(value.strip())
        hostname = uri.hostname
        route = uri.path or "/"
        params = sorted(set(k for k, _ in parse_qsl(uri.query, keep_blank_values=True,
                                                   max_num_fields=50, errors="strict")))
        loopback = hostname in {"localhost", "127.0.0.1"}
        approved_port = uri.port in (None, 80, 443) or (loopback and uri.scheme == "http" and
                                                       uri.port is not None and 1 <= uri.port <= 65535)
        valid = (uri.scheme in {"http", "https"} and hostname and not uri.username and
                 not uri.password and not uri.fragment and approved_port
                 and ROUTE.fullmatch(route) and ".." not in route.split("/")
                 and redact(route) == route and
                 all(PARAM.fullmatch(p) and redact(p) == p for p in params))
    except (ValueError, UnicodeError):
        valid = False
    if not valid:
        return None, "invalid"
    if hostname not in policy["hosts"] or not any(
            p == "/" or route == p.rstrip("/") or route.startswith(p.rstrip("/") + "/")
            for p in policy["path_prefixes"]):
        return None, "out_of_scope"
    return (hostname, route, tuple(params)), None


def inventory(cfg, source_path, source="manual", report=None):
    authorized(cfg)
    require("web" in cfg, "Add an approved web methodology policy.")
    require(source in {"manual", "waybackurls", "katana"}, "Unknown URL list source.")
    policy = cfg["web"]
    validate_config(policy)
    lines, digest = read_lines(source_path)
    require(len(lines) <= policy["max_urls"], "URL evidence exceeds approved line limit.")
    routes, seen = [], set()
    counts = {"accepted": 0, "duplicate": 0, "out_of_scope": 0, "invalid": 0}
    dynamic = cfg.get("dynamic", {})
    dynamic_origin = origin_key(dynamic["base_url"]) if dynamic.get("base_url") else None
    checked = {check["id"]: check for check in report.get("checks", [])} if report else {}
    findings = {f["path"].removeprefix("api/"): f["finding_id"]
                for f in report.get("findings", []) if f.get("repo") == "dynamic"} if report else {}
    for value in lines:
        authorized(cfg)
        key, rejection = approved_route(policy, value)
        if rejection:
            counts[rejection] += 1
            continue
        hostname, route, params = key
        origin = origin_key(value)
        if (origin, key) in seen:
            counts["duplicate"] += 1
            continue
        seen.add((origin, key))
        linked = [case["id"] for case in dynamic.get("cases", [])
                  if origin == dynamic_origin and case.get("path") == route
                  and (case["type"] not in {"sqli", "html_reflection"} or case["parameter"] in params)]
        routes.append({"origin": origin[0] + "://" + hostname + ":" + str(origin[2]),
                       "host": hostname, "path": route, "parameters": list(params),
                       "source_sha256": digest, "source": source,
                       "candidate": "query-review" if params else "route-review",
                       "approved_cases": linked,
                       "api_checks": [{"case_id": case_id, "status": checked[case_id]["status"],
                                       "evidence_id": checked[case_id]["evidence_id"],
                                       "finding_id": findings.get(case_id)}
                                      for case_id in linked if case_id in checked]})
        counts["accepted"] += 1
    return {"source_sha256": digest, "counts": counts, "routes": routes,
            "stages": [
                {"id": "collect", "tools": ["waybackurls", "katana"], "mode": "operator-supplied",
                 "rule": "Import an operator-provided list; never treat archived URLs as live authorization."},
                {"id": "filter", "tools": ["scopeaudit-web"], "mode": "completed",
                 "rule": "Exact hosts and approved path prefixes; strip query values and deduplicate."},
                {"id": "triage", "tools": ["kxss"], "mode": "manual-decision",
                 "rule": "Parameter reflections are leads only; kxss is an incomplete prototype with false positives."},
                {"id": "validate", "tools": ["scopeaudit-api", "sqlmap", "zap", "nuclei"],
                 "mode": "manual-decision",
                 "rule": "Only a declared fixture case may be run by ScopeAudit. External active checks need a separate template, target and request budget."},
                {"id": "report", "tools": ["scopeaudit-web", "scopeaudit-api"], "mode": "planned",
                 "rule": "Promote a lead only after evidence review and a reproducible approved check."},
            ],
            "tools": [{"id": name, **info} for name, info in TOOLS.items()
                      if name in {"waybackurls", "katana", "kxss", "nuclei", "sqlmap", "zap", "scopeaudit-api", "scopeaudit-web"}]}
