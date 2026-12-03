"""Public, opt-in research. Persist structured reference facts, never advisory prose."""
import csv
import hashlib
import io
import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

from . import network
from .scope import AuditError, authorized, redact, require
from .reports import save

ID = re.compile(r"(?:CVE-\d{4}-\d{4,9}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}|(?:OSV|PYSEC|GO|RUSTSEC)-\d{4}-\d+|ASVS-5\.0\.0-\d+\.\d+\.\d+)")
NAME = re.compile(r"(?:@[a-z0-9._-]+/)?[a-zA-Z0-9][a-zA-Z0-9._-]{0,120}")
VERSION = re.compile(r"[0-9][0-9a-zA-Z.+!_-]{0,79}")
ASVS = "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv"
GH = "https://api.github.com/advisories"
HEADERS = {"Accept": "application/json", "User-Agent": "ScopeAudit/1.1"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ranges(v, name=None, ecosystem=None):
    out = []
    for a in v.get("affected", []):
        p = a.get("package", {})
        if not NAME.fullmatch(p.get("name", "")) or p.get("ecosystem") not in {"npm", "PyPI"}:
            continue
        if name and (name != p["name"] or ecosystem != p["ecosystem"]):
            continue
        for r in a.get("ranges", []):
            if r.get("type") in {"SEMVER", "ECOSYSTEM"}:
                events = [{k: val for k, val in e.items() if k in {"introduced","fixed","last_affected","limit"}
                           and isinstance(val, str) and VERSION.fullmatch(val)} for e in r.get("events", [])]
                if events and all(len(e) == 1 for e in events):
                    out.append({"package": p["name"], "ecosystem": p["ecosystem"], "type": r["type"], "events": events})
    return out


def osv_reference(v, source="OSV"):
    rid = v["id"]
    require(ID.fullmatch(rid), "Unsupported public advisory ID.")
    rs = ranges(v)
    return {"id": rid, "source": source, "url": "https://osv.dev/vulnerability/" + rid, "retrieved": now(),
            "affected": rs, "fixed": sorted({e["fixed"] for r in rs for e in r["events"] if "fixed" in e}),
            "listed_versions": [{"package":a["package"]["name"],"ecosystem":a["package"]["ecosystem"],
                                "versions":[x for x in a.get("versions",[]) if isinstance(x,str) and VERSION.fullmatch(x)]}
                               for a in v.get("affected",[]) if a.get("versions") and NAME.fullmatch(a.get("package",{}).get("name",""))],
            "aliases": [s for s in v.get("aliases", []) if ID.fullmatch(s)]}


def cache_path(state, key):
    return Path(state) / "research" / (hashlib.sha256(key.encode()).hexdigest() + ".json")


def cached(state, key):
    if not state:
        return []
    p = cache_path(state, key)
    return json.loads(p.read_text()) if p.is_file() else []


def fetch_asvs(key):
    uri = urllib.request.Request(ASVS, headers=HEADERS)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), network.NoRedirect())
    try:
        with opener.open(uri, timeout=15) as response:
            raw = response.read(1024 * 1024)
        rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
        row = next((r for r in rows if r["req_id"] == "V" + key.removeprefix("ASVS-5.0.0-")), None)
    except (OSError, ValueError, KeyError):
        raise AuditError("ASVS catalogue unavailable.") from None
    require(row, "ASVS requirement not found.")
    return {"id": key, "source": "OWASP ASVS", "url": ASVS, "retrieved": now(),
            "control": row["req_description"], "affected": [], "fixed": []}


def gh_record(g, source, url):
    facts = []
    for v in g.get("vulnerabilities", []):
        p = v.get("package") or {}
        if NAME.fullmatch(p.get("name", "")):
            patch = v.get("first_patched_version")
            if isinstance(patch, dict):
                patch = patch.get("identifier")
            facts.append({"package": p["name"], "ecosystem": p.get("ecosystem"),
                          "range": str(v.get("vulnerable_version_range", ""))[:160],
                          "fixed": patch if isinstance(patch, str) and VERSION.fullmatch(patch) else None})
    return {"id": g.get("ghsa_id"), "source": source, "url": url, "retrieved": now(),
            "affected": facts, "fixed": sorted({v["fixed"] for v in facts if v["fixed"]})}


def public_advisory(key):
    require(isinstance(key,str) and ID.fullmatch(key), "Invalid public advisory identifier.")
    refs = []
    try:
        v = network.request("https://api.osv.dev/v1/vulns/" + key, HEADERS)
    except AuditError as e:
        if not key.startswith("CVE-") or "404" not in str(e):
            raise
        matches = network.request(GH + "?" + urlencode({"cve_id": key}), HEADERS)
        require(matches and ID.fullmatch(matches[0]["ghsa_id"]), "Public advisory not found.")
        v = network.request("https://api.osv.dev/v1/vulns/" + matches[0]["ghsa_id"], HEADERS)
    require(key in [v["id"], *v.get("aliases", [])], "Public advisory identity mismatch.")
    refs.append(osv_reference(v))
    ghsa = next((s for s in [v["id"], *v.get("aliases", [])] if s.startswith("GHSA-") and ID.fullmatch(s)), None)
    if ghsa:
        g = network.request(GH + "/" + ghsa, HEADERS)
        require(g.get("ghsa_id") == ghsa, "GitHub advisory identity mismatch.")
        refs.append(gh_record(g, "GitHub Advisory Database", "https://github.com/advisories/" + ghsa))
        vendor = g.get("repository_advisory_url") or ""
        if re.fullmatch(r"https://api\.github\.com/repos/[\w.-]+/[\w.-]+/security-advisories/" + re.escape(ghsa), vendor):
            item = network.request(vendor, HEADERS)
            require(item.get("ghsa_id") == ghsa, "Maintainer advisory identity mismatch.")
            refs.append(gh_record(item, "Maintainer repository advisory", vendor))
        upstream = re.fullmatch(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", g.get("source_code_location") or "")
        if upstream:
            project = upstream[1]
            # Maintainer bulletins and release metadata are separate from the advisory's version claims.
            bulletin = f"https://github.com/{project}/security/advisories/{ghsa}"
            if not vendor and bulletin in g.get("references", []):
                item = network.request(f"https://api.github.com/repos/{project}/security-advisories/{ghsa}", HEADERS)
                require(item.get("ghsa_id") == ghsa, "Maintainer advisory identity mismatch.")
                refs.append(gh_record(item,"Maintainer repository advisory",bulletin))
            for version in refs[1]["fixed"][:3]:
                tag = "v" + version
                try:
                    release = network.request(f"https://api.github.com/repos/{project}/releases/tags/{quote(tag,safe='')}", HEADERS)
                except AuditError as err:
                    if "404" in str(err):
                        continue
                    raise
                if release.get("tag_name") == tag and not release.get("draft"):
                    refs.append({"id":ghsa,"source":"Maintainer release","url":f"https://github.com/{project}/releases/tag/{tag}",
                                 "retrieved":now(),"release":version,"published":release.get("published_at"),"affected":[],"fixed":[]})
    cve = next((s for s in [key, *v.get("aliases", [])] if s.startswith("CVE-") and ID.fullmatch(s)), None)
    if cve:
        url = "https://cveawg.mitre.org/api/cve/" + cve
        c = network.request(url, HEADERS)
        require(c["cveMetadata"]["cveId"] == cve, "CNA record identity mismatch.")
        cna = c["containers"]["cna"]
        facts = [{"product": str(a.get("product", ""))[:120],
                  "versions": [{k: str(v[k])[:100] for k in ("version","lessThan","lessThanOrEqual","status") if k in v}
                               for v in a.get("versions", [])[:100]]} for a in cna.get("affected", [])[:50]]
        refs.append({"id": cve, "source": "Official CNA record", "url": url, "retrieved": now(),
                     "affected": facts, "fixed": []})
    return refs


def research(cfg, state, key, online=False, package=None):
    authorized(cfg)
    if package:
        eco, name, ver = package
        require(eco in {"npm", "PyPI"} and NAME.fullmatch(name) and VERSION.fullmatch(ver)
                and redact(name) == name and redact(ver) == ver
                and f"{eco}/{name}" in cfg.get("public_packages", []),
                "Package must match the operator's approved public package list.")
        key = f"{eco}/{name}@{ver}"
    else:
        require(isinstance(key, str) and ID.fullmatch(key), "Provide a public CVE, GHSA, OSV or ASVS identifier.")
    if not online:
        require(cache_path(state, key).is_file(), "No cached research. Use --online to permit public lookups.")
        return cached(state, key)
    if package:
        data = network.request("https://api.osv.dev/v1/query", HEADERS,
                               {"package": {"ecosystem": eco, "name": name}, "version": ver})
        refs = []
        for v in data.get("vulns", [])[:50]:
            authorized(cfg)
            refs.extend(public_advisory(v["id"]))
        refs.append({"id": key, "source": "OSV package query", "url": "https://api.osv.dev/v1/query",
                     "retrieved": now(), "affected": [], "fixed": [], "matched": len(data.get("vulns", []))})
    elif key.startswith("ASVS-"):
        refs = [fetch_asvs(key)]
    else:
        refs = public_advisory(key)
    authorized(cfg)
    save(cache_path(state, key), json.dumps(refs, ensure_ascii=False))
    for ref in refs:
        if ID.fullmatch(ref["id"]) and ref["source"] == "OSV":
            subset = [r for r in refs if r["id"] in {ref["id"], *ref.get("aliases", [])}]
            for identifier in [ref["id"], *ref.get("aliases", [])]:
                save(cache_path(state, identifier), json.dumps(subset))
    return refs
