"""Offline rules, pinned scanner adapters and safe projection of imported evidence."""
import hashlib
import ctypes
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml
from detect_secrets.plugins.aws import AWSKeyDetector
from detect_secrets.plugins.github_token import GitHubTokenDetector
from detect_secrets.plugins.keyword import KeywordDetector
from detect_secrets.plugins.openai import OpenAIDetector
from detect_secrets.plugins.private_key import PrivateKeyDetector
from detect_secrets.plugins.slack import SlackDetector
from packaging.version import Version, InvalidVersion

from .scope import AuditError, Temporary, TOKEN, redact, require

# Severity, confidence, reasoning, remediation, related ASVS 5.0.0 requirement.
RULES = {
    "JS-TLS": ("high", "high", "An HTTPS agent explicitly disables server certificate verification.", "Enable rejectUnauthorized and configure the trusted CA.", "12.3.2"),
    "OSV-LOCK": ("medium", "high", "A locked package matches a public advisory.", "Regenerate and rescan the lock with a patched release.", "15.2.1"),
    "SECRET": ("high", "medium", "A credential detector matched a literal on this line.",
               "Verify ownership, revoke or rotate the value, then load its replacement from a secret store.", "13.3.1"),
    "B602": ("high", "medium", "Bandit identified a subprocess call using a shell.",
             "Pass an argument list with shell=False and validate each external argument.", "1.2.5"),
    "B608": ("medium", "medium", "Bandit identified SQL composed from strings.",
             "Bind external values using the database driver's query parameters.", "1.2.4"),
    "B501": ("high", "high", "A request explicitly disables certificate verification.",
             "Enable certificate verification and configure a trusted CA bundle.", "12.3.2"),
    "B307": ("medium", "high", "Bandit identified a call to eval.",
             "Parse the expected data type with a constrained parser such as json.loads.", None),
    "B506": ("medium", "high", "Bandit identified an unsafe YAML load call.",
             "Use yaml.safe_load for untrusted data and validate the resulting structure.", None),
    "DEP-PIN": ("medium", "high", "The manifest entry is outside the supported exact-pin format.",
                "Generate a fully resolved list of name==version entries, including transitive dependencies.", None),
    "DEP-ADVISORY": ("medium", "high", "The pinned distribution matches a published advisory.",
                     "Review the advisory and upgrade to a compatible fixed version. Rebuild the lock and test.", "15.2.1"),
    "DOCKER-ROOT": ("medium", "high", "The final Dockerfile stage explicitly selects root.",
                    "Create a dedicated unprivileged account and select it with USER in the final stage.", None),
    "COMPOSE-PRIV": ("high", "high", "A Compose service requests privileged execution.",
                    "Remove privileged mode and add only the individual capabilities the service requires.", None),
    "CI-WRITE": ("high", "high", "The workflow or job grants write-all token permissions.",
                 "Set explicit read permissions and grant individual write scopes only to jobs that need them.", None),
    "CI-TLS": ("high", "high", "The GitLab pipeline disables Git TLS verification in variables.",
               "Remove GIT_SSL_NO_VERIFY and install the trusted CA certificate on the runner.", "12.3.2"),
    "API-HTTP": ("medium", "high", "The API document advertises a plaintext HTTP server.",
                 "Configure HTTPS on the endpoint and update the server URL in the API document.", "12.2.1"),
    "IMPORT": ("medium", "low", "The supplied SARIF scanner reported a finding at this location.",
               "Inspect the original rule in the supplied report, apply its remediation and rerun the scanner.", None),
    "CI-CHECK": ("medium", "low", "The approved GitHub check annotated this source location.",
                 "Review this annotation in the approved check run, fix the identified code and rerun CI.", None),
}
BANDIT = ("B307", "B501", "B506", "B602", "B608")
DETECTORS = (KeywordDetector(), AWSKeyDetector(), GitHubTokenDetector(), OpenAIDetector(),
             PrivateKeyDetector(), SlackDetector())
LEVEL = {"note": "low", "warning": "medium", "error": "high",
         "notice": "low", "failure": "high", "none": "info"}


def finding(rule, path, line, tool, **updates):
    severity, confidence, reason, fix, control = RULES[rule]
    item = {"rule": rule, "path": path, "line": line if type(line) is int and line > 0 else None,
            "severity": severity, "confidence": confidence, "reason": reason, "fix": fix,
            "asvs": ["v5.0.0-" + control] if control else [], "tools": [tool],
            "detail": "", "model": None}
    item.update(updates)
    return item


def bandit(path, source):
    args = [sys.executable, "-I", "-m", "bandit", "-q", "--ignore-nosec", "-t", ",".join(BANDIT),
            "-f", "json", "-"]
    with tempfile.TemporaryDirectory() as tmp:
        parent_pid = os.getpid()
        libc = ctypes.CDLL(None)

        def stop_with_worker():
            libc.prctl(1, signal.SIGKILL, 0, 0, 0)
            if os.getppid() != parent_pid:
                os._exit(1)

        p = subprocess.run(args, input=source.encode(), capture_output=True, cwd=tmp,
                           preexec_fn=stop_with_worker,
                           env={"PATH": os.defpath, "HOME": tmp, "LC_ALL": "C.UTF-8"})
    require(p.returncode in (0, 1), "Bandit failed. Check the pinned installation.")
    report = json.loads(p.stdout)
    require(not report["errors"], "Bandit could not parse an approved Python file.")
    return [finding(r["test_id"], path, r["line_number"], "Bandit",
                    severity=r["issue_severity"].lower(), confidence=r["issue_confidence"].lower(),
                    column=r.get("col_offset", 0) + 1)
            for r in report["results"]]


def config_scan(path, source):
    if Path(path).name.startswith("Dockerfile"):
        user = None
        for n, raw in enumerate(source.splitlines(), 1):
            words = raw.strip().split()
            if words and words[0].upper() == "FROM":
                user = None
            if len(words) >= 2 and words[0].upper() == "USER":
                user = n if words[1].split(":")[0] in {"root", "0"} else None
        return [finding("DOCKER-ROOT", path, user, "ScopeAudit")] if user else []
    matches = []
    try:
        # Reject aliases rather than expanding untrusted, potentially recursive graphs.
        require(not any(isinstance(t, yaml.tokens.AliasToken) for t in yaml.scan(source)),
                "YAML aliases require manual review.")
        node = yaml.compose(source, Loader=yaml.BaseLoader)
        require(isinstance(node, yaml.MappingNode), "Expected a configuration mapping.")

        def walk(n, trail):
            require(len(trail) < 64, "Configuration nesting limit exceeded.")
            if isinstance(n, yaml.MappingNode):
                keys = set()
                for key, value in n.value:
                    require(isinstance(key, yaml.ScalarNode) and key.value not in keys, "Ambiguous YAML mapping.")
                    keys.add(key.value)
                    walk(value, trail + [key.value])
            elif isinstance(n, yaml.SequenceNode):
                for child in n.value:
                    walk(child, trail + [None])
            else:
                rule = None
                if (len(trail) == 3 and trail[0] == "services" and trail[-1] == "privileged"
                        and n.value.lower() == "true" and Path(path).name.startswith(("compose.", "docker-compose."))):
                    rule = "COMPOSE-PRIV"
                if ((trail == ["permissions"] or (len(trail) == 3 and trail[0] == "jobs" and trail[2] == "permissions"))
                        and n.value == "write-all" and "/.github/workflows/" in "/" + path):
                    rule = "CI-WRITE"
                if path.endswith(".gitlab-ci.yml") and trail[-2:] == ["variables", "GIT_SSL_NO_VERIFY"] and n.value.lower() in {"true", "1"}:
                    rule = "CI-TLS"
                if Path(path).stem.lower() in {"openapi", "swagger"} and (
                        (trail == ["servers", None, "url"] and n.value.lower().startswith("http://"))
                        or (trail == ["schemes", None] and n.value.lower() == "http")):
                    rule = "API-HTTP"
                if rule:
                    matches.append(finding(rule, path, n.start_mark.line + 1, "ScopeAudit"))
        walk(node, [])
    except (yaml.YAMLError, RecursionError):
        raise AuditError("Invalid or excessively nested YAML/JSON configuration.") from None
    return matches


def dependencies(path, source, online):
    from pip_audit._service.interface import ResolvedDependency, ServiceError
    from pip_audit._service.pypi import PyPIService
    import requests
    rows = []
    notes = []
    with tempfile.TemporaryDirectory() as tmp:
        service = PyPIService(cache_dir=Path(tmp), timeout=10) if online else None
        if service:
            service.session.trust_env = False
            service.session.max_redirects = 0
        for line, raw in enumerate(source.splitlines(), 1):
            raw = raw.split("#", 1)[0].strip()
            if not raw:
                continue
            pin = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]{0,120})==([A-Za-z0-9.!+_-]{1,100})", raw)
            try:
                ver = Version(pin[2]) if pin else None
            except InvalidVersion:
                ver = None
            if ver is None or redact(raw) != raw:
                rows.append(finding("DEP-PIN", path, line, "ScopeAudit"))
                notes.append("A non-exact or unsupported entry was excluded from advisory lookup.")
                continue
            if not online:
                notes.append("PyPI lookup disabled by scope. Exact pins received a format check only.")
                continue
            name = pin[1].lower()
            try:
                checked, vulns = service.query(ResolvedDependency(name, ver))
            except (ServiceError, requests.RequestException, OSError):
                raise Temporary("PyPI lookup failed. Check network access and retry.") from None
            if checked.is_skipped():
                notes.append("PyPI has no record for a pinned distribution/version.")
            for v in vulns:
                require(re.fullmatch(r"(?:PYSEC|CVE|GHSA)-[A-Za-z0-9-]{5,60}", v.id), "Unsupported advisory identifier.")
                fixed = ", ".join(str(n) for n in v.fix_versions)
                rows.append(finding("DEP-ADVISORY", path, line, "pip-audit", detail=name + "/" + v.id,
                                    reason=f"{name} {ver} matches published advisory {v.id}.",
                                    fix=(f"Review {v.id} and test a compatible patched release. Advisory fix versions: {fixed}."
                                         if fixed else RULES["DEP-ADVISORY"][3])))
    return rows, sorted(set(notes))


def sarif(path, source, allowed):
    from urllib.parse import unquote
    try:
        doc = json.loads(source)
        require(doc["version"] == "2.1.0" and isinstance(doc["runs"], list), "Expected SARIF 2.1.0.")
        rows = []
        skipped = 0
        for run in doc["runs"]:
            for result in run.get("results", []):
                if result.get("kind", "fail") in {"pass", "notApplicable", "informational"}:
                    continue
                rid = result.get("ruleId", "")
                # Known rules can merge with direct observations. Unknown IDs use an opaque lookup key.
                known = rid if rid in RULES and rid not in {"IMPORT", "DEP-ADVISORY", "CI-CHECK"} else "IMPORT"
                key = ""
                if known == "IMPORT":
                    if re.fullmatch(r"(?:CVE-\d{4}-\d{4,8}|GHSA-[2-9cfghjmpqrvwx-]{14}|DL\d{4}|CKV_[A-Z]{2,12}_\d{1,5})", rid):
                        key = rid
                    else:
                        key = hashlib.sha256((str(run["tool"]["driver"]["name"]) + "\0" + rid).encode()).hexdigest()[:16]
                flows = []
                for flow in result.get("codeFlows", []):
                    for thread in flow.get("threadFlows", []):
                        points = []
                        for step in thread.get("locations", []):
                            loc = step.get("location", {}).get("physicalLocation", {})
                            art = loc.get("artifactLocation", {})
                            uri = unquote(art.get("uri", ""))
                            if uri not in allowed or art.get("uriBaseId"):
                                points = []
                                break
                            line = loc.get("region", {}).get("startLine")
                            points.append({"file": uri, "line": line if type(line) is int and line > 0 else None})
                        if points:
                            flows.append(points)
                tool = run["tool"]["driver"]["name"]
                metadata = {"tool_rule": rid if re.fullmatch(r"[A-Za-z0-9./_-]{1,100}",rid) and redact(rid)==rid else key,
                            "origin_tool": redact(tool) if re.fullmatch(r"[A-Za-z0-9 ._-]{1,60}",tool) else "Imported scanner",
                            "flows": flows}
                emitted = False
                if not result.get("locations"):
                    rows.append(finding(known, path, None, "SARIF/" + path, detail=key, **metadata,
                                        reason=RULES[known][2] + " The scanner supplied no source location; the path identifies the report."))
                    continue
                for loc in result.get("locations", []):
                    place = loc.get("physicalLocation", {})
                    art = place.get("artifactLocation", {})
                    name = unquote(art.get("uri", ""))
                    if art.get("uriBaseId") or name not in allowed:
                        continue
                    updates = {"detail": key, **metadata}
                    if known == "IMPORT":
                        updates["severity"] = LEVEL.get(result.get("level", "warning"), "medium")
                    rows.append(finding(known, name, place.get("region", {}).get("startLine"),
                                        "SARIF/" + path, **updates))
                    emitted = True
                skipped += int(not emitted)
        notes = [f"{skipped} SARIF results had no eligible repository-relative location."] if skipped else []
        return rows, notes
    except (ValueError, KeyError, TypeError, AttributeError):
        raise AuditError("Malformed SARIF report.") from None


def scan(path, typ, source, allowed, online):
    if typ == "reports":
        return sarif(path, source, allowed)
    rows, notes = [], []
    for n, line in enumerate(source.splitlines(), 1):
        token_assignment = re.search(r"""(?i)\b(?:\w*_)?token\s*[:=]\s*["'][^"'\s]{8,}["']""", line)
        if token_assignment or TOKEN.search(line) or any(next(d.analyze_string(line), None) for d in DETECTORS):
            rows.append(finding("SECRET", path, n, "detect-secrets + ScopeAudit"))
    if typ == "source" and path.endswith(".py"):
        rows.extend(bandit(path, source))
    elif typ == "dependencies":
        extra, notes = dependencies(path, source, online)
        rows.extend(extra)
    elif typ in {"docker", "ci", "openapi"}:
        rows.extend(config_scan(path, source))
    return rows, notes

