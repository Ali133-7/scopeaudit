"""Finite, authenticated API checks against an approved test origin."""
import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import evidence, jobs, reports, research, test_catalog
from .scope import AuditError, authorized, load_scope, redact, require

NAME = re.compile(r"[a-z][a-z0-9_-]{0,39}")
ENV = re.compile(r"[A-Z][A-Z0-9_]{1,80}")
PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@/{\}-]{0,250}")
TYPES = {"access", "anonymous_access", "sqli", "stored_xss", "html_reflection", "headers", "cookie_flags", "manual"}
SAFE_HEADERS = {"strict-transport-security", "content-security-policy", "x-content-type-options",
                "referrer-policy", "cache-control"}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


def path(value, template=False):
    require(isinstance(value, str) and PATH.fullmatch(value) and not value.startswith("//")
            and ".." not in value.split("/") and (template or "{id}" not in value),
            "Unsafe API path.")


def validate_config(policy):
    require(isinstance(policy, dict) and
            {"base_url", "accounts", "cases", "max_requests"} <= set(policy) <=
            {"base_url", "accounts", "cases", "max_requests", "min_interval_ms"},
            "Invalid dynamic test policy.")
    url = urllib.parse.urlsplit(policy["base_url"])
    require(url.hostname and not url.username and not url.password and not url.path.strip("/")
            and not url.query and not url.fragment and
            (url.scheme == "https" or url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1"}),
            "Use an HTTPS origin or local loopback.")
    require(url.port is None or 1 <= url.port <= 65535, "Invalid test API port.")
    require(type(policy["max_requests"]) is int and 1 <= policy["max_requests"] <= 200,
            "Invalid request limit.")
    require(type(policy.get("min_interval_ms", 0)) is int and
            0 <= policy.get("min_interval_ms", 0) <= 5000, "Invalid request interval.")
    accounts = policy["accounts"]
    require(isinstance(accounts, dict) and 1 <= len(accounts) <= 8, "Invalid test accounts.")
    for name, account in accounts.items():
        require(NAME.fullmatch(name) and isinstance(account, dict) and set(account) == {"role", "token_env"}
                and NAME.fullmatch(account["role"]) and ENV.fullmatch(account["token_env"]),
                "Invalid account credential reference.")
    cases = policy["cases"]
    require(isinstance(cases, list) and 1 <= len(cases) <= 50, "Invalid test cases.")
    seen = set()
    for case in cases:
        require(isinstance(case, dict) and NAME.fullmatch(case.get("id", "")) and
                case["id"] not in seen and case.get("type") in TYPES, "Invalid test case.")
        seen.add(case["id"])
        if case["type"] == "access":
            require(set(case) == {"id", "type", "path", "owner", "other", "denied_status", "fixture_marker"} and
                    case["owner"] in accounts and case["other"] in accounts and
                    case["owner"] != case["other"] and case["denied_status"] in (403, 404) and
                    re.fullmatch(r"[A-Za-z0-9_-]{4,80}", case["fixture_marker"]),
                    "Invalid access case.")
            require(accounts[case["owner"]]["role"] != accounts[case["other"]]["role"],
                    "Access case requires distinct account roles.")
            path(case["path"])
        elif case["type"] == "anonymous_access":
            require(set(case) == {"id", "type", "path", "owner", "denied_status", "fixture_marker"} and
                    case["owner"] in accounts and case["denied_status"] in (401, 403, 404) and
                    re.fullmatch(r"[A-Za-z0-9_-]{4,80}", case["fixture_marker"]),
                    "Invalid anonymous access case.")
            path(case["path"])
        elif case["type"] == "sqli":
            required = {"id", "type", "path", "account", "parameter", "fixture_marker"}
            require(required <= set(case) <= required | {"location"} and
                    case["account"] in accounts and
                    case.get("location", "query") in {"query", "json"} and
                    re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,50}", case["parameter"]) and
                    re.fullmatch(r"[A-Za-z0-9_-]{4,80}", case["fixture_marker"]),
                    "Invalid SQL case.")
            path(case["path"])
        elif case["type"] == "html_reflection":
            require(set(case) == {"id", "type", "path", "account", "parameter"} and
                    case["account"] in accounts and
                    re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,50}", case["parameter"]),
                    "Invalid HTML reflection case.")
            path(case["path"])
        elif case["type"] == "headers":
            required = case.get("required_headers")
            require(set(case) == {"id", "type", "path", "account", "required_headers"} and
                    case["account"] in accounts and isinstance(required, list) and 1 <= len(required) <= 8 and
                    len(set(required)) == len(required) and set(required) <= SAFE_HEADERS,
                    "Invalid required-header case.")
            path(case["path"])
        elif case["type"] == "cookie_flags":
            require(set(case) == {"id", "type", "path", "account", "cookie", "same_site"} and
                    isinstance(case["account"], str) and case["account"] in accounts and
                    isinstance(case["cookie"], str) and
                    re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,79}", case["cookie"]) and
                    isinstance(case["same_site"], str) and
                    case["same_site"] in {"Strict", "Lax", "None"},
                    "Invalid named session-cookie case.")
            path(case["path"])
        elif case["type"] == "manual":
            selected = case.get("accounts")
            require(set(case) == {"id", "type", "path", "method", "category", "accounts"} and
                    case["method"] in METHODS and case["category"] in test_catalog.MANUAL and
                    isinstance(selected, list) and len(selected) <= 8 and len(set(selected)) == len(selected)
                    and set(selected) <= set(accounts), "Invalid manual review case.")
            path(case["path"], template=True)
        else:
            require(set(case) == {"id", "type", "write_path", "read_path", "delete_path",
                                  "writer", "viewer", "field"} and
                    case["writer"] in accounts and case["viewer"] in accounts and
                    re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,50}", case["field"]),
                    "Invalid stored XSS case.")
            path(case["write_path"])
            for key in ("read_path", "delete_path"):
                path(case[key], template=True)
                require(case[key].count("{id}") == 1, "Fixture path needs one {id}.")
    require(sum({**test_catalog.AUTOMATED, "manual": 0}[c["type"]] for c in cases)
            <= policy["max_requests"], "Request limit cannot cover all cases.")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def execute(scope, policy):
    validate_config(policy)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    budget = policy["max_requests"]
    origin = policy["base_url"].rstrip("/")
    checks, findings = [], []
    last_request = None

    def cookie_headers(headers):
        if hasattr(headers, "get_all"):
            return headers.get_all("Set-Cookie", [])
        value = headers.get("Set-Cookie", "")
        return [value] if value else []

    def call(account, method, endpoint, query=None, body=None, allow_denied=False):
        nonlocal budget, last_request
        authorized(scope)
        require(budget > 0, "Approved request limit exceeded.")
        budget -= 1
        path(endpoint)
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/html",
                   "User-Agent": "ScopeAudit/1.7"}
        if account is not None:
            token = os.getenv(policy["accounts"][account]["token_env"])
            require(token and "\n" not in token and "\r" not in token,
                    "Missing test credential in environment.")
            headers["Authorization"] = "Bearer " + token
        target = origin + endpoint + ("?" + urllib.parse.urlencode(query) if query else "")
        request = urllib.request.Request(target, method=method,
                    data=json.dumps(body).encode() if body is not None else None,
                    headers=headers)
        interval = policy.get("min_interval_ms", 0) / 1000
        if last_request is not None and interval:
            delay = interval - (time.monotonic() - last_request)
            if delay > 0:
                time.sleep(delay)
                authorized(scope)
        last_request = time.monotonic()
        try:
            with opener.open(request, timeout=10) as response:
                cookies = cookie_headers(response.headers)
                result = (response.status, response.headers.get("Content-Type", ""), response.read(65537),
                          {key.lower(): value for key, value in response.headers.items()}, cookies)
        except urllib.error.HTTPError as error:
            cookies = cookie_headers(error.headers)
            result = (error.code, error.headers.get("Content-Type", ""), error.read(65537),
                      {key.lower(): value for key, value in error.headers.items()}, cookies)
        except OSError:
            raise AuditError("Approved test API unreachable.") from None
        require(len(result[2]) <= 65536, "Test response exceeds limit.")
        status, _, data, response_headers, _ = result
        challenge = (response_headers.get("cf-mitigated", "").lower() == "challenge" or
                     b"captcha" in data[:2048].lower() or
                     b"verify you are human" in data[:2048].lower())
        require(not (status == 429 or status >= 500 or 300 <= status < 400 or
                     status == 401 and account is not None or
                     status == 403 and not allow_denied or challenge),
                "Protection or service-limit response received; audit stopped without retry.")
        return result

    for case in policy["cases"]:
        authorized(scope)
        status = "needs_review"
        reason = "The response requires manual review."
        facts = {}
        typ = case["type"]
        if typ == "access":
            own = call(case["owner"], "GET", case["path"])
            other = call(case["other"], "GET", case["path"], allow_denied=True)
            marker = case["fixture_marker"].encode()
            facts = {"owner_status": own[0], "other_status": other[0],
                     "owner_fixture_visible": marker in own[2],
                     "other_fixture_visible": marker in other[2]}
            if own[0] == 200 and facts["owner_fixture_visible"] and other[0] == case["denied_status"]:
                status, reason = "passed", "The owner reads the fixture and the other account is denied."
            elif own[0] == other[0] == 200 and facts["owner_fixture_visible"] and facts["other_fixture_visible"]:
                status, reason = "failed", "The other account can read the owner's fixture."
        elif typ == "anonymous_access":
            own = call(case["owner"], "GET", case["path"])
            anonymous = call(None, "GET", case["path"], allow_denied=True)
            marker = case["fixture_marker"].encode()
            facts = {"owner_status": own[0], "anonymous_status": anonymous[0],
                     "owner_fixture_visible": marker in own[2],
                     "anonymous_fixture_visible": marker in anonymous[2]}
            if own[0] == 200 and facts["owner_fixture_visible"] and anonymous[0] == case["denied_status"]:
                status, reason = "passed", "Owner reads the fixture and the anonymous request is denied."
            elif own[0] == anonymous[0] == 200 and facts["owner_fixture_visible"] and facts["anonymous_fixture_visible"]:
                status, reason = "failed", "An anonymous request can read the owned fixture."
        elif typ == "sqli":
            marker = case["fixture_marker"]
            def query(value):
                if case.get("location", "query") == "json":
                    return call(case["account"], "POST", case["path"], body={case["parameter"]: value})
                return call(case["account"], "GET", case["path"], {case["parameter"]: value})
            base = query(marker)
            yes = query(marker + "' OR '1'='1")
            no = query(marker + "' AND '1'='2")
            facts = {"statuses": [base[0], yes[0], no[0]],
                     "location": case.get("location", "query"),
                     "fixture_visible": [marker.encode() in r[2] for r in (base, yes, no)]}
            if facts["statuses"] == [200, 200, 200] and facts["fixture_visible"][0]:
                if facts["fixture_visible"] == [True, True, False]:
                    status, reason = "failed", "Boolean probes changed approved fixture visibility."
                elif facts["fixture_visible"] == [True, True, True]:
                    status, reason = "passed", "All probes returned the same fixture visibility."
        elif typ == "html_reflection":
            marker = "sa-" + uuid.uuid4().hex[:18]
            probe = '<sa-probe data-id="' + marker + '"></sa-probe>'
            response = call(case["account"], "GET", case["path"], {case["parameter"]: probe})
            html_response = "text/html" in response[1].lower()
            raw = response[0] == 200 and html_response and probe.encode() in response[2]
            encoded = response[0] == 200 and html_response and html.escape(probe).encode() in response[2]
            facts = {"response_status": response[0], "html_content_type": html_response,
                     "raw_markup": raw, "encoded_markup": encoded}
            if raw:
                status, reason = "failed", "Inert marker appeared as raw HTML markup; review the output context."
            elif encoded:
                status, reason = "passed", "Inert marker was HTML encoded in the response."
        elif typ == "headers":
            response = call(case["account"], "GET", case["path"])
            missing = sorted(set(case["required_headers"]) - set(response[3]))
            facts = {"response_status": response[0], "required_headers": sorted(case["required_headers"]),
                     "missing_headers": missing}
            if response[0] == 200:
                status = "failed" if missing else "passed"
                reason = ("Declared response headers are missing." if missing else
                          "Declared response headers are present.")
        elif typ == "cookie_flags":
            response = call(case["account"], "GET", case["path"])
            matching = []
            for header in response[4]:
                pieces = [part.strip() for part in header.split(";")]
                if not pieces or pieces[0].split("=", 1)[0] != case["cookie"]:
                    continue
                flags = {part.lower() for part in pieces[1:]}
                missing = []
                if "secure" not in flags:
                    missing.append("Secure")
                if "httponly" not in flags:
                    missing.append("HttpOnly")
                if "samesite=" + case["same_site"].lower() not in flags:
                    missing.append("SameSite=" + case["same_site"])
                matching.append(missing)
            facts = {"response_status": response[0], "cookie_name": case["cookie"],
                     "matching_cookies": len(matching),
                     "missing_attributes": sorted({flag for row in matching for flag in row})}
            if response[0] == 200 and matching:
                status = "failed" if facts["missing_attributes"] else "passed"
                reason = ("Named session cookie lacks declared protection attributes." if
                          status == "failed" else "Named session cookie has the declared attributes.")
            elif response[0] == 200:
                reason = "Named session cookie was not issued on this response; review its issuance route."
        elif typ == "manual":
            step, criterion = test_catalog.MANUAL[case["category"]]
            facts = {"category": case["category"], "method": case["method"], "path": case["path"],
                     "review_step": step, "success_criterion": criterion}
            reason = "This category requires application-specific human evidence."
        else:
            marker = "sa-" + uuid.uuid4().hex[:18]
            probe = '<script>window.__scopeaudit_marker="' + marker + '"</script>'
            created = call(case["writer"], "POST", case["write_path"], body={case["field"]: probe})
            try:
                identifier = json.loads(created[2])["id"]
            except (ValueError, KeyError, TypeError):
                raise AuditError("Fixture creation returned no ID.") from None
            require(re.fullmatch(r"[A-Za-z0-9_-]{1,80}", str(identifier)), "Unsafe fixture ID.")
            read = case["read_path"].replace("{id}", str(identifier))
            delete = case["delete_path"].replace("{id}", str(identifier))
            try:
                viewed = call(case["viewer"], "GET", read)
                raw = viewed[0] == 200 and "text/html" in viewed[1].lower() and probe.encode() in viewed[2]
                encoded = html.escape(probe).encode() in viewed[2]
                facts = {"create_status": created[0], "view_status": viewed[0],
                         "raw_script_element": raw, "html_encoded": encoded}
                if raw:
                    status, reason = "failed", "The stored fixture appears as a script element in HTML."
                elif viewed[0] == 200 and encoded:
                    status, reason = "passed", "The stored fixture is HTML encoded."
            finally:
                deleted = call(case["writer"], "DELETE", delete)
                facts["cleanup_status"] = deleted[0]
                if deleted[0] not in (200, 202, 204):
                    status, reason = "needs_review", "Fixture cleanup failed."
        ref = None if typ == "manual" else "http-" + evidence.key(case["id"], facts)[:24]
        checks.append({"id": case["id"], "type": typ, "status": status, "reason": reason,
                       "evidence_id": ref, "facts": facts})
        if status == "failed":
            rule = {"access": "API-ACCESS", "anonymous_access": "API-ANONYMOUS-ACCESS",
                    "sqli": "API-SQLI", "stored_xss": "API-STORED-XSS",
                    "html_reflection": "API-HTML-REFLECTION", "headers": "API-REQUIRED-HEADERS",
                    "cookie_flags": "API-COOKIE-FLAGS"}[typ]
            control = {"access": "8.2.2", "anonymous_access": "8.2.2", "sqli": "1.2.4",
                       "stored_xss": "1.2.1", "html_reflection": "1.2.1"}.get(typ)
            finding = {"repo": "dynamic", "path": "api/" + case["id"], "line": None, "rule": rule,
                       "detail": "", "severity": "low" if typ == "headers" else
                       "medium" if typ in {"html_reflection", "cookie_flags"} else "high",
                       "confidence": "medium", "reason": reason,
                       "fix": {"access": "Enforce object ownership on reads.",
                               "anonymous_access": "Require authentication before returning an owned object.",
                               "sqli": "Bind query parameters.",
                               "stored_xss": "Encode stored data for the HTML output context.",
                               "html_reflection": "Encode untrusted text for the HTML output context.",
                               "headers": "Configure the headers required by this approved test policy.",
                               "cookie_flags": "Apply Secure, HttpOnly and the declared SameSite policy to this session cookie."}[typ],
                       "asvs": ["v5.0.0-" + control] if control else [],
                       "tools": ["ScopeAudit API"], "model": None,
                       "anchor": evidence.key(typ, case["id"]), "references": ([{
                           "id": "ASVS-5.0.0-" + control, "source": "OWASP ASVS 5.0.0 mapping",
                           "url": research.ASVS, "retrieved": None, "affected": [], "fixed": []}]
                           if control else [{"id": "OWASP-SESSION-COOKIE", "source": "OWASP Session Management Cheat Sheet",
                                             "url": "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                                             "retrieved": None, "affected": [], "fixed": []}]
                           if typ == "cookie_flags" else []),
                       "evidence": [{"id": ref, "tool": "ScopeAudit API", "rule_id": rule,
                                     "file": case.get("path", case.get("read_path")), "line": None,
                                     "source_file": "api/" + case["id"], "source_sha256": None,
                                     "facts": facts}]}
            findings.append(finding)
    return checks, reports.normalized(findings), policy["max_requests"] - budget


def run(db, state, scope_path, jid=None, resume=False):
    cfg, signature = load_scope(scope_path)
    require("dynamic" in cfg, "Add an approved dynamic test policy.")
    if jid is None:
        jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            row = jobs.job(db, jid)
            require(row["status"] in {"queued", "running", "interrupted", "paused"},
                    "API test job is terminal. Start a fresh job.")
            engine = db.execute("SELECT engine FROM job_versions WHERE job=?", (jid,)).fetchone()
            require(engine is None or engine[0] == "1.2.0-api", "Job belongs to another scanner.")
            require(row["hash"] in (None, signature), "Dynamic scope changed. Start a fresh job.")
            with db:
                db.execute("INSERT OR IGNORE INTO job_versions VALUES(?,?)", (jid, "1.2.0-api"))
                db.execute("UPDATE jobs SET status='running',hash=?,stop=?,reason=NULL WHERE id=?",
                           (signature, 0 if resume else row["stop"], jid))
                jobs.event(db, jid, "Authorized API test started.")
            def guard():
                authorized(cfg)
                require(jobs.digest(Path(scope_path).read_bytes()) == signature, "Dynamic scope changed.")
                if jobs.job(db, jid)["stop"]:
                    raise jobs.Paused("Job stopped by operator. Resume repeats the API cases.")
            checks, findings, count = jobs.bounded(execute, (cfg, cfg["dynamic"]), guard,
                                                   cfg["limits"]["job_seconds"])
            report = {"version": "2.3.0", "job": jid, "authorization": redact(cfg["authorization"]["reference"]),
                      "started": jobs.job(db, jid)["created"], "finished": datetime.now(timezone.utc).isoformat(),
                      "policy": jobs.digest(json.dumps(cfg["dynamic"], sort_keys=True).encode()),
                      "scope_sha256": signature, "scanners": {"api": "1.2.0"}, "files": 0,
                      "notes": [], "inventory": {"scanned": [], "skipped": []},
                      "requests": count, "checks": checks, "findings": findings}
            for fmt in ("md", "json", "sarif"):
                reports.save(state / "reports" / jid / ("report." + fmt), reports.render(report, fmt))
            with db:
                db.execute("UPDATE jobs SET status='completed',report=? WHERE id=?", (json.dumps(report), jid))
                jobs.event(db, jid, "Authorized API tests completed.")
            return jid
    except jobs.Paused as error:
        with db:
            db.execute("UPDATE jobs SET status='paused',reason=? WHERE id=?", (str(error), jid))
            jobs.event(db, jid, str(error))
        raise
    except AuditError as error:
        with db:
            db.execute("UPDATE jobs SET status='failed',reason=? WHERE id=?", (str(error), jid))
            jobs.event(db, jid, str(error))
        raise
    except KeyboardInterrupt:
        with db:
            db.execute("UPDATE jobs SET status='interrupted',reason=? WHERE id=?",
                       ("Interrupted; resume repeats the API cases.", jid))
            jobs.event(db, jid, "Interrupted; resume repeats the API cases.")
        raise
