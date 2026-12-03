"""Trusted scope configuration and descriptor-relative source access (Linux)."""
import hashlib
import json
import os
import re
import stat
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

LIMIT = 1024 * 1024
MAX_FILES = 5000
KINDS = {"source", "dependencies", "docker", "ci", "openapi", "reports"}
SKIP = {".git", ".hg", ".svn", "node_modules", ".venv", "__pycache__", "vendor"}
LANG = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".c", ".cpp",
        ".h", ".rb", ".php", ".cs", ".sh", ".kt", ".swift"}
TOKEN = re.compile(r"(?i)(?:sk-(?:ant-|proj-)?[a-z0-9_-]{12,}|gh[pousr]_[a-z0-9_]{12,}|github_pat_[a-z0-9_]+|AIza[\w-]{20,}|AKIA[A-Z0-9]{16}|-----BEGIN [^-]*PRIVATE KEY-----)")
KEYS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GITHUB_TOKEN")


class AuditError(Exception):
    """Only application-owned messages may be exposed to the operator."""


class Temporary(AuditError):
    pass


def redact(value):
    value = str(value)
    for key in KEYS:
        secret = os.environ.get(key)
        if secret:
            value = value.replace(secret, "[redacted]")
    return TOKEN.sub("[redacted]", value)


def require(ok, message):
    if not ok:
        raise AuditError(message)


def rel(name, dot=False):
    if dot and name == ".":
        return name
    require(isinstance(name, str) and len(name) <= 700 and redact(name) == name
            and all(0 < len(p.encode()) <= 255 and p not in {".", ".."} | SKIP
                    and not any(c in ":\\" or unicodedata.category(c).startswith("C") for c in p)
                    for p in name.split("/")), "Unsafe or excluded relative path in scope.")
    return name


def inside(path, dirs):
    return any(d == "." or path == d or path.startswith(d + "/") for d in dirs)


def kind(path, reports=()):
    p = PurePosixPath(path)
    if path in reports:
        return "reports"
    if p.name == "package-lock.json":
        return "dependencies"
    if p.name.startswith("requirements") and p.suffix == ".txt":
        return "dependencies"
    if p.name == "Dockerfile" or p.name.startswith("Dockerfile.") or p.name in {
            "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
        return "docker"
    if ("/.github/workflows/" in "/" + path or p.name == ".gitlab-ci.yml") and p.suffix in {".yml", ".yaml"}:
        return "ci"
    if p.stem.lower() in {"openapi", "swagger"} and p.suffix in {".yaml", ".yml", ".json"}:
        return "openapi"
    if p.suffix in LANG:
        return "source"
    return None


def stamp(value):
    t = datetime.fromisoformat(value)
    require(t.tzinfo is not None, "Authorization dates require a UTC offset.")
    return t


def authorized(cfg):
    a = cfg.get("authorization", {})
    require(isinstance(a, dict) and isinstance(a.get("reference"), str) and
            a["reference"].strip(), "Missing authorization reference.")
    try:
        start, end = stamp(a["from"]), stamp(a["until"])
    except (KeyError, TypeError, ValueError):
        raise AuditError("Missing or invalid authorization dates.") from None
    now = datetime.now(timezone.utc)
    require(start <= now, "Authorization has not started.")
    require(now < end, "Authorization expired.")


def checked_keys(obj, allowed):
    require(isinstance(obj, dict) and set(obj) <= set(allowed), "Unknown configuration field.")


def strings(value, empty=False):
    require(isinstance(value, list) and (empty or value) and
            all(isinstance(x, str) for x in value) and len(set(value)) == len(value),
            "Expected a list of unique strings.")
    return value


def load_scope(path):
    try:
        raw = Path(path).read_bytes()
        require(len(raw) <= LIMIT, "Scope exceeds size limit.")
        cfg = json.loads(raw)
        checked_keys(cfg, {"version", "authorization", "repos", "provider", "pypi", "limits", "scanners", "public_packages", "dynamic", "web", "autonomous", "web_live", "network", "discovery", "workflow"})
        authorized(cfg)
        require(cfg["version"] == 1 and isinstance(cfg["repos"], list) and
                (cfg["repos"] or "dynamic" in cfg or "web" in cfg or "network" in cfg),
                "Specify scope version 1 and an approved repository, API, web, or network policy.")
        ids = set()
        for repo in cfg["repos"]:
            common = {"id", "sources", "reports", "ci_permissions"}
            remote = "github" in repo
            checked_keys(repo, common | ({"github", "commit", "files", "check_runs"} if remote
                                         else {"root", "directories", "reported_files"}))
            ident = repo["id"]
            require(re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", ident) and ident not in ids and redact(ident) == ident,
                    "Each repository needs a unique lowercase ID.")
            ids.add(ident)
            require(set(strings(repo["sources"])) <= KINDS, "Unapproved source category.")
            reports = strings(repo.get("reports", []), empty=True)
            for p in reports:
                rel(p)
                require(p.endswith(".sarif") and "reports" in repo["sources"], "Explicit SARIF report required.")
            if remote:
                require(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*", repo["github"])
                        and re.fullmatch(r"[a-f0-9]{40}", repo["commit"]), "GitHub requires owner/repo and full commit SHA.")
                files = strings(repo["files"])
                for f in files:
                    require(kind(rel(f), reports) in repo["sources"], "GitHub file outside approved categories.")
                require(set(reports) <= set(files), "Report outside GitHub file list.")
                checks = repo.get("check_runs", [])
                require(isinstance(checks, list) and all(type(i) is int and i > 0 for i in checks)
                        and (not checks or "reports" in repo["sources"]), "Invalid check run approval.")
            else:
                require(isinstance(repo["root"], str) and repo["root"].strip(), "Specify a nonempty repository root.")
                root = Path(repo["root"])
                require(".." not in root.parts, "Parent traversal in root.")
                repo["root"] = str(Path(os.path.abspath(Path(path).parent / root)))
                dirs = [rel(d, dot=True) for d in strings(repo["directories"])]
                require(all(inside(p, dirs) for p in reports), "Report outside approved directories.")
                evidence = strings(repo.get("reported_files", []), empty=True)
                require(not evidence or reports, "reported_files requires an approved SARIF input.")
                for name in evidence:
                    require(inside(rel(name), dirs) and kind(name) is not None,
                            "Reported file outside approved directories or file types.")
        require(type(cfg.get("pypi", False)) is bool, "pypi must be boolean.")
        require(set(strings(cfg.get("scanners", ["semgrep","osv-scanner"]), empty=True)) <= {"semgrep","osv-scanner"}, "Unknown native scanner.")
        strings(cfg.get("public_packages", []), empty=True)
        for repo in cfg["repos"]:
            for path, jobs in repo.get("ci_permissions", {}).items():
                require(kind(rel(path)) == "ci" and isinstance(jobs, dict), "Invalid CI policy path.")
                for job, perms in jobs.items():
                    require(isinstance(job, str) and isinstance(perms, dict) and
                            all(isinstance(k,str) and v in {"read","write","none"} for k,v in perms.items()), "Invalid job permissions policy.")
        if "dynamic" in cfg:
            from .dynamic import validate_config
            validate_config(cfg["dynamic"])
        if "autonomous" in cfg:
            from .autonomous import validate_config as validate_autonomous
            validate_autonomous(cfg)
        if "web" in cfg:
            from .web_methodology import validate_config
            validate_config(cfg["web"])
        if "web_live" in cfg:
            from .web_check import validate_config as validate_web_live
            validate_web_live(cfg)
        if "network" in cfg:
            from .network_inventory import validate_config as validate_network
            validate_network(cfg["network"])
        if "discovery" in cfg:
            from .web_discovery import validate_config as validate_discovery
            validate_discovery(cfg)
        if "workflow" in cfg:
            from .workflow import validate_config as validate_workflow
            validate_workflow(cfg)
        llm = cfg.get("provider", {"name": "none"})
        checked_keys(llm, {"name", "model", "send_snippets","timeout_seconds"})
        require(llm["name"] in {"none", "openai", "anthropic", "gemini", "ollama"}
                and type(llm.get("send_snippets", False)) is bool, "Invalid provider policy.")
        require(type(llm.get("timeout_seconds",20)) is int and 1 <= llm.get("timeout_seconds",20) <= 300, "Invalid provider timeout.")
        if llm["name"] != "none":
            require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9:_.-]{0,95}", llm["model"]) and
                    redact(llm["model"]) == llm["model"], "Specify a valid model ID.")
        lim = cfg.setdefault("limits", {})
        checked_keys(lim, {"job_seconds", "task_seconds", "retries"})
        for key, default, lo, hi in [("job_seconds", 3600, 1, 86400),
                                      ("task_seconds", 90, 1, 1800), ("retries", 1, 0, 3)]:
            n = lim.setdefault(key, default)
            require(type(n) is int and lo <= n <= hi, "Invalid execution limit.")
        return cfg, hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise AuditError("Invalid or unreadable scope. Check the documented schema.") from None


@contextmanager
def directory(path):
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in Path(path).parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    except OSError:
        raise AuditError("Authorized path unavailable or contains a link. Check source permissions.") from None
    finally:
        os.close(fd)


def read_local(repo, path):
    require(inside(rel(path), repo["directories"]), "File outside approved directory.")
    target = Path(repo["root"]) / path
    with directory(target.parent) as fd:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(target.name, flags, dir_fd=fd), "rb") as stream:
            st = os.fstat(stream.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "Non-regular or linked input refused.")
            data = stream.read(LIMIT + 1)
            require(len(data) <= LIMIT, "Approved input exceeds 1 MiB limit.")
            return data


def discover(repo, skipped=None):
    found = set()
    seen = 0

    def visit(fd, prefix, depth):
        nonlocal seen
        require(depth <= 40, "Directory nesting exceeds limit.")
        with os.scandir(fd) as entries:
            for entry in entries:
                seen += 1
                require(seen <= 100000, "Directory entry limit exceeded.")
                path = (prefix + "/" if prefix else "") + entry.name
                def skip(reason):
                    if skipped is not None:
                        skipped.append({"repo": repo["id"], "path": redact(path), "reason": reason})
                if entry.name in SKIP or entry.is_symlink():
                    skip("Excluded directory name" if entry.name in SKIP else "Symbolic link")
                    continue
                if entry.is_dir(follow_symlinks=False):
                    rel(path)
                    sub = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        visit(sub, path, depth + 1)
                    finally:
                        os.close(sub)
                elif kind(path, repo.get("reports", [])) in repo["sources"] and entry.is_file(follow_symlinks=False):
                    if entry.stat(follow_symlinks=False).st_nlink == 1:
                        found.add(rel(path))
                        require(len(found) <= MAX_FILES, "Input file limit exceeded.")
                    else:
                        skip("Multiple hard links")
                else:
                    skip("Unsupported or unauthorized source category")
    for d in repo["directories"]:
        with directory(Path(repo["root"]) / d) as fd:
            visit(fd, "" if d == "." else d, 0)
    require(set(repo.get("reports", [])) <= found, "An approved report is missing or linked.")
    return sorted(found)

