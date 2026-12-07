"""Fixed native commands applied to private, single-input snapshots."""
import ctypes
import hashlib
import json
import os
import signal
import subprocess
import tempfile
from pathlib import Path

from .analysis import finding
from .research import ID, NAME, VERSION, osv_reference
from .scope import AuditError, Temporary, redact, require

PROJECT = Path(__file__).resolve().parents[1]
VERSIONS = {"semgrep": "1.187.0", "osv-scanner": "2.7.1"}
LANGUAGE = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript"}
CHECKS = {"py.requests.disable-verify": "B501", "js.tls.reject-unauthorized": "JS-TLS"}


def command(tool, args, cwd, extra=None):
    directory = Path(os.getenv("SCOPEAUDIT_TOOLS", PROJECT / ".tools")).resolve()
    exe = directory / tool
    installer = "install_nuclei.py" if tool == "nuclei" else "install_tools.py"
    require(exe.is_file(), "Install the pinned scanner with deploy/" + installer + ".")
    env = {"PATH": os.defpath, "HOME": str(cwd), "TMPDIR": str(cwd), "LANG": "C.UTF-8",
           "GOMAXPROCS": "1", "LD_LIBRARY_PATH": str(directory), **(extra or {})}
    parent = os.getpid()
    libc = ctypes.CDLL(None)
    def terminate_on_parent_exit():
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)
        if os.getppid() != parent:
            os._exit(1)
    try:
        return subprocess.run([str(exe), *args], cwd=cwd, env=env, capture_output=True,
                              timeout=60, preexec_fn=terminate_on_parent_exit)
    except subprocess.TimeoutExpired:
        raise Temporary("Native scanner timed out.") from None


def semgrep(path, source):
    ext = Path(path).suffix
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        name = "input" + ext
        (root / name).write_text(source, encoding="utf-8")
        p = command("semgrep-core", ["-json_nodots", "-j", "1", "-timeout", "20", "-rules",
                    str(PROJECT / "rules/semgrep.yml"), "-lang", LANGUAGE[ext], name], root)
        require(p.returncode == 0, "Semgrep failed to analyze the approved snapshot.")
        d = json.loads(p.stdout)
        require(d.get("version") == VERSIONS["semgrep"] and not d.get("errors")
                and name in d["paths"]["scanned"], "Incomplete Semgrep coverage or version mismatch.")
        return [finding(CHECKS[r["check_id"]], path, r["start"]["line"], "Semgrep",
                        tool_rule=r["check_id"], column=r["start"]["col"])
                for r in d["results"] if r["path"] == name and r["check_id"] in CHECKS]


def lock_entries(source):
    def unique(pairs):
        result = dict(pairs)
        require(len(result)==len(pairs), "Duplicate npm lock keys require manual review.")
        return result
    doc = json.loads(source, object_pairs_hook=unique)
    require(doc.get("lockfileVersion") in {2, 3} and isinstance(doc.get("packages"), dict),
            "Expected npm package-lock v2 or v3 with a packages map.")
    entries = {}
    for key, spec in doc["packages"].items():
        if not key or "node_modules/" not in key or spec.get("link"):
            continue
        name = spec.get("name") or key.rsplit("node_modules/", 1)[1]
        ver = spec.get("version", "")
        if NAME.fullmatch(name) and VERSION.fullmatch(ver) and redact(key) == key:
            entries[key] = (name, ver)
    return entries


def osv(path, source):
    db = Path(os.getenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "/var/lib/scopeaudit-osv")).resolve()
    archive = db / "osv-scalibr/npm/all.zip"
    require(archive.is_file(), "Install the npm offline OSV database before scanning package-lock.json.")
    with archive.open("rb") as f:
        db_sha = hashlib.file_digest(f, "sha256").hexdigest()
    entries = lock_entries(source)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        name = "package-lock.json"
        (root / name).write_text(source, encoding="utf-8")
        version = command("osv-scanner", ["--version"], root)
        require(VERSIONS["osv-scanner"] in version.stdout.decode(), "OSV-Scanner version mismatch.")
        p = command("osv-scanner", ["scan", "source", "--offline", "--no-resolve", "--all-packages",
                                   "-L", name, "-f", "json"], root, {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(db)})
        require(p.returncode in {0, 1} and b"error" not in p.stderr.lower(), "OSV-Scanner failed or reported partial extraction.")
        data = json.loads(p.stdout)
        rows, scanned = [], set()
        for group in data.get("results", []):
            require(Path(group["source"]["path"]) == root / name, "Unexpected OSV source.")
            for item in group.get("packages", []):
                pkg = item["package"]
                pair = (pkg["name"], pkg["version"])
                scanned.add(pair)
                for vuln in item.get("vulnerabilities", []):
                    require(ID.fullmatch(vuln["id"]), "Unsupported OSV advisory identifier.")
                    ref = osv_reference(vuln, "OSV offline database")
                    for locator, installed in entries.items():
                        if installed == pair:
                            rows.append(finding("OSV-LOCK", path, None, "OSV-Scanner", detail="/".join([pkg["name"],vuln["id"]]),
                                                locator=locator, package=pkg["name"], installed=pkg["version"],
                                                advisory=vuln["id"], references=[ref], tool_rule=vuln["id"],
                                                reason=f"{pair[0]} {pair[1]} matches {vuln['id']} in the lockfile.",
                                                fix="Update the dependency, regenerate the lock and test a compatible release. Documented fixes: "
                                                    + (", ".join(ref["fixed"]) or "consult the maintainer") + "."))
        require(set(entries.values()) <= scanned and (p.returncode == 0 or rows), "Incomplete OSV package coverage.")
        return rows, {"database_sha256": db_sha, "scanned": sorted([list(x) for x in scanned])}
