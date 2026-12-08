import ctypes
import fcntl
import hashlib
import json
import logging
import multiprocessing
import os
import resource
import signal
import sqlite3
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

from . import analysis, network, reports, evidence, native, triage
from .scope import (AuditError, Temporary, MAX_FILES, authorized, discover, kind,
                    load_scope, read_local, redact, require)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def database(state):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    db = sqlite3.connect(state / "jobs.sqlite", timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, scope TEXT NOT NULL, created TEXT NOT NULL, status TEXT NOT NULL,
            hash TEXT, stop INTEGER DEFAULT 0, report TEXT, reason TEXT, planned INTEGER DEFAULT 0,
            failures INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS tasks (
            job TEXT, seq INTEGER, meta TEXT NOT NULL, result TEXT, failures INTEGER DEFAULT 0,
            PRIMARY KEY(job,seq));
        CREATE TABLE IF NOT EXISTS job_versions (job TEXT PRIMARY KEY, engine TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events (
            job TEXT, at TEXT, message TEXT);
        CREATE TABLE IF NOT EXISTS verified_findings (
            before_job TEXT NOT NULL, after_job TEXT NOT NULL, finding_id TEXT NOT NULL,
            status TEXT NOT NULL, evidence_id TEXT NOT NULL,
            PRIMARY KEY(before_job, after_job, finding_id));
        CREATE TABLE IF NOT EXISTS hunter_decisions (
            scope_hash TEXT NOT NULL, case_id TEXT NOT NULL, disposition TEXT NOT NULL,
            reference TEXT, PRIMARY KEY(scope_hash, case_id));
    """)
    return db


def event(db, jid, msg):
    db.execute("INSERT INTO events VALUES(?,?,?)", (jid, now(), redact(msg)))


def create(db, path):
    jid = uuid.uuid4().hex[:16]
    with db:
        db.execute("INSERT INTO jobs(id,scope,created,status) VALUES(?,?,?,'queued')",
                   (jid, os.path.abspath(path), now()))
        event(db, jid, "Job created.")
    return jid


def job(db, jid):
    row = db.execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
    require(row is not None, "Unknown job ID.")
    return row


@contextmanager
def lock(state, name, *, wait=False):
    with (state / (name + ".lock")).open("a") as fp:
        try:
            fcntl.flock(fp, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AuditError("A worker already owns this job or schedule.") from None
        yield


def plan(cfg, state):
    tasks = []
    skipped = []
    for repo in cfg["repos"]:
        authorized(cfg)
        if "github" in repo:
            entries = network.git_files(repo)
        else:
            for d in repo["directories"]:
                source = Path(repo["root"]) / d
                require(not (state.is_relative_to(source) or source.is_relative_to(state)),
                        "Keep the state directory separate from approved input directories.")
            entries = {p: digest(read_local(repo, p)) for p in discover(repo, skipped)}
        for path, oid in entries.items():
            tasks.append({"repo": repo["id"], "path": path, "oid": oid, "kind": kind(path, repo.get("reports", []))})
        for n in repo.get("check_runs", []):
            tasks.append({"repo": repo["id"], "check": n})
    require(len(tasks) <= MAX_FILES, "Job file limit exceeded.")
    if skipped:
        tasks.append({"repo": cfg["repos"][0]["id"], "skipped": skipped})
    return tasks


def analyze(cfg, task, allowed, state=None):
    repo = next(r for r in cfg["repos"] if r["id"] == task["repo"])
    if "skipped" in task:
        return {"findings": [], "notes": [], "skipped": task["skipped"]}
    source = None
    proof = {}
    sha = None
    if "check" in task:
        rows = [analysis.finding("CI-CHECK", a["path"], a.get("start_line"),
                                 "GitHub check/" + str(task["check"]),
                                 severity=analysis.LEVEL.get(a.get("annotation_level"), "medium"))
                for a in network.annotations(repo, task["check"])]
        notes = []
    else:
        path = task["path"]
        if "github" in repo:
            data = network.git_read(repo, task["oid"])
        else:
            data = read_local(repo, path)
            require(digest(data) == task["oid"], "An input changed after planning. Start a fresh job.")
        try:
            source = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise AuditError("An approved input is not UTF-8 text.") from None
        sha = digest(data)
        scanners = cfg.get("scanners", ["semgrep","osv-scanner"])
        if Path(path).name == "package-lock.json":
            rows, notes = [], []
            if "osv-scanner" in scanners:
                rows, proof = native.osv(path, source)
            else:
                return {"findings": [], "notes": ["OSV-Scanner disabled."], "skipped": [
                    {"repo": repo["id"], "path": path, "reason": "OSV-Scanner disabled"}]}
        else:
            rows, notes = analysis.scan(path, task["kind"], source, allowed, cfg.get("pypi", False))
            if task["kind"] == "source" and Path(path).suffix in native.LANGUAGE and "semgrep" in scanners:
                rows.extend(native.semgrep(path, source))
    require(len(rows) <= 5000, "Finding limit exceeded in an input.")
    evidence.annotate(rows, repo["id"], task.get("path", "check/" + str(task.get("check"))),
                      task.get("kind"), source, sha or digest(json.dumps(rows).encode()), state)
    if cfg.get("provider", {}).get("send_snippets") and task.get("kind") == "source" and task["path"].endswith(".py"):
        for f in rows:
            if f["rule"] != "SECRET":
                f["_masked"] = network.masked_snippet(source, f["line"])
    return {"findings": rows, "notes": sorted(set(notes)), "sha256": sha, "proof": proof}


def isolated(pipe, parent, action, args):
    try:
        os.setsid()
        # Linux parent-death signal also releases inherited locks on abrupt worker loss.
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)
        if os.getppid() != parent:
            os._exit(1)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
        logging.disable(logging.CRITICAL)
        with open(os.devnull, "w") as null:
            os.dup2(null.fileno(), 1)
            os.dup2(null.fileno(), 2)
        pipe.send(("ok", action(*args)))
    except Temporary as e:
        pipe.send(("retry", str(e)))
    except AuditError as e:
        pipe.send(("error", str(e)))
    except PermissionError:
        pipe.send(("error", "Access denied. Ask the source owner to correct read permissions."))
    except Exception as e:
        pipe.send(("error", "Input or adapter failure (" + type(e).__name__ + "). Check format and pinned installation."))
    finally:
        pipe.close()


def bounded(action, args, guard, seconds):
    ctx = multiprocessing.get_context("fork")
    rx, tx = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=isolated, args=(tx, os.getpid(), action, args))
    proc.start()
    tx.close()
    deadline = time.monotonic() + seconds
    try:
        while True:
            guard()
            if time.monotonic() >= deadline:
                raise Temporary("Task deadline exceeded.")
            if rx.poll(0.1):
                try:
                    status, result = rx.recv()
                except EOFError:
                    raise Temporary("Task worker exited before checkpoint.") from None
                guard()
                if status == "retry":
                    raise Temporary(result)
                if status == "error":
                    raise AuditError(result)
                return result
    finally:
        # Kill the entire unit, including a scanner subprocess, on stop or deadline.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            if proc.is_alive():
                proc.kill()
        proc.join()
        rx.close()
        proc.close()


class Paused(AuditError):
    pass


def run(db, state, jid, resume=False):
    row = job(db, jid)
    with lock(state, jid):
        row = job(db, jid)
        require(row["status"] in {"queued", "running", "interrupted", "paused"}, "Job is terminal. Start a fresh job.")
        if resume and row["stop"]:
            with db:
                db.execute("UPDATE jobs SET stop=0 WHERE id=?", (jid,))
        def finish(status, reason):
            with db:
                db.execute("UPDATE jobs SET status=?,reason=? WHERE id=?", (status, reason, jid))
                event(db, jid, reason)
        try:
            cfg, signature = load_scope(row["scope"])
            require(cfg["repos"], "Static review requires at least one repository.")
            engine = db.execute("SELECT engine FROM job_versions WHERE job=?", (jid,)).fetchone()
            require(not row["planned"] or (engine and engine[0]=="1.1.0"), "Different checkpoint engine. Start a fresh 1.1 job.")
            with db:
                db.execute("INSERT OR IGNORE INTO job_versions VALUES(?,?)",(jid,"1.1.0"))
            require(row["hash"] in (None, signature), "Scope changed. Start a fresh job.")
            with db:
                db.execute("UPDATE jobs SET status='running',hash=?,reason=NULL WHERE id=?", (signature, jid))
                event(db, jid, "Worker started with current authorization.")
            deadline = time.monotonic() + cfg["limits"]["job_seconds"]

            def guard():
                authorized(cfg)
                # Re-read the live grant so revocation also cancels a running unit.
                require(digest(Path(row["scope"]).read_bytes()) == signature, "Scope changed or revoked. Start a fresh job.")
                if db.execute("SELECT stop FROM jobs WHERE id=?", (jid,)).fetchone()[0]:
                    raise Paused("Stopped by operator. Completed checkpoints retained.")
                require(time.monotonic() < deadline, "Job deadline exceeded.")

            def unit(action, args, seq=None):
                table, cond, params = ("jobs", "id=?", (jid,)) if seq is None else ("tasks", "job=? AND seq=?", (jid, seq))
                while True:
                    guard()
                    try:
                        return bounded(action, args, guard, cfg["limits"]["task_seconds"])
                    except Temporary as e:
                        with db:
                            db.execute(f"UPDATE {table} SET failures=failures+1 WHERE {cond}", params)
                            count = db.execute(f"SELECT failures FROM {table} WHERE {cond}", params).fetchone()[0]
                            event(db, jid, f"Transient failure, attempt {count}. {e}")
                        if count > cfg["limits"]["retries"]:
                            raise AuditError("Retry budget exhausted. " + str(e)) from None

            if not row["planned"]:
                tasks = unit(plan, (cfg, state))
                with db:
                    db.executemany("INSERT INTO tasks(job,seq,meta) VALUES(?,?,?)",
                                   [(jid, i, json.dumps(v)) for i, v in enumerate(tasks)])
                    db.execute("UPDATE jobs SET planned=1 WHERE id=?", (jid,))
            items = db.execute("SELECT seq,meta,result IS NOT NULL AS done FROM tasks WHERE job=? ORDER BY seq", (jid,)).fetchall()
            allowed = {}
            for item in items:
                meta = json.loads(item["meta"])
                files = allowed.setdefault(meta["repo"], set())
                if "path" in meta and meta["kind"] != "reports":
                    files.add(meta["path"])
            file_count = sum(len(v) for v in allowed.values()) + sum(len(r.get("reports", [])) for r in cfg["repos"])
            for repo in cfg["repos"]:
                allowed.setdefault(repo["id"], set()).update(repo.get("reported_files", []))
            for item in items:
                if item["done"]:
                    continue
                meta = json.loads(item["meta"])
                try:
                    result = unit(analyze, (cfg, meta, allowed[meta["repo"]], state), item["seq"])
                except Paused:
                    raise
                except AuditError as e:
                    label = meta.get("path", "CI check")
                    raise AuditError(f"{meta['repo']}/{label}: {e}") from None
                with db:
                    db.execute("UPDATE tasks SET result=? WHERE job=? AND seq=?",
                               (json.dumps(result), jid, item["seq"]))
            guard()
            findings, notes = [], set()
            inventory = {"scanned": [], "skipped": []}
            for item in db.execute("SELECT meta,result FROM tasks WHERE job=? ORDER BY seq", (jid,)):
                meta, result = map(json.loads, item)
                findings.extend(result["findings"])
                inventory["skipped"].extend(result.get("skipped", []))
                if "path" in meta and not result.get("skipped"):
                    inventory["scanned"].append({"repo": meta["repo"], "path": meta["path"],
                        "sha256": result.get("sha256"), "kind": meta["kind"], "proof": result.get("proof", {})})
                label = meta["repo"] + "/" + meta.get("path", "CI")
                notes.update(label + " — " + n for n in result["notes"])
            versions = {t: version(t) for t in ("bandit", "detect-secrets", "pip-audit", "PyYAML")}
            versions.update({k: native.VERSIONS[k] for k in cfg.get("scanners", native.VERSIONS)})
            policy = [{k: v for k, v in r.items() if k not in {"commit", "check_runs"}} |
                      {"ci_checks": len(r.get("check_runs", []))} for r in cfg["repos"]]
            signature_policy = digest(json.dumps([policy, bool(cfg.get("pypi")), versions, "1.1.0"],
                                                  sort_keys=True).encode())
            report = {"version": "1.1.0", "job": jid, "authorization": redact(cfg["authorization"]["reference"]),
                      "started": row["created"], "finished": now(), "policy": signature_policy,
                      "scope_sha256": signature, "scanners": versions,
                      "files": len(inventory["scanned"]), "inventory": inventory,
                      "notes": sorted(notes), "findings": reports.normalized(findings)}
            llm = cfg.get("provider", {"name":"none"})
            for finding in report["findings"]:
                masked = finding.pop("_masked", None)
                if llm["name"] == "none":
                    continue
                guard()
                remaining = min(llm.get("timeout_seconds",20)+4, deadline - time.monotonic() - 3)
                if remaining < 1:
                    report["notes"].append("Model time budget exhausted. Human review required.")
                    llm = {"name":"none"}
                    continue
                try:
                    finding["model"] = bounded(network.explain, (llm, finding, masked), guard, remaining)
                    finding["triage_state"], finding["triage_note"] = triage.review(finding)
                except Paused:
                    raise
                except AuditError as e:
                    guard()
                    report["notes"].append("Optional interpretation unavailable. " + str(e))
                    llm = {"name":"none"}
            dest = state / "reports" / jid
            dest.parent.mkdir(exist_ok=True)
            with tempfile.TemporaryDirectory(dir=state) as tmp:
                bundle = Path(tmp) / "reports"
                for fmt in ("md", "json", "sarif"):
                    reports.save(bundle / ("report." + fmt), reports.render(report, fmt))
                guard()
                with db:
                    changed = db.execute("UPDATE jobs SET report=?,status='completed',reason=NULL WHERE id=? AND stop=0",
                                         (json.dumps(report), jid)).rowcount
                    if not changed:
                        raise Paused("Stopped by operator. Completed checkpoints retained.")
                    if dest.exists():
                        # Recover a complete bundle published immediately before a process crash.
                        for path in bundle.iterdir():
                            os.replace(path, dest / path.name)
                    else:
                        os.replace(bundle, dest)
                    event(db, jid, "Review completed. Reports available.")
        except Paused as e:
            finish("paused", str(e))
        except KeyboardInterrupt:
            finish("interrupted", "Worker interrupted. Completed checkpoints retained.")
            raise AuditError("Job interrupted.") from None
        except (AuditError, OSError) as e:
            msg = str(e) if isinstance(e, AuditError) else "Scope, state or input unavailable. Check read/write access."
            finish("failed", msg)
            raise AuditError(msg) from None


def status(db, jid):
    row = job(db, jid)
    if row["status"] == "running":
        state = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent
        try:
            with lock(state, jid), db:
                state_name = "paused" if row["stop"] else "interrupted"
                changed = db.execute("UPDATE jobs SET status=?,reason=? WHERE id=? AND status='running'",
                                     (state_name, "Worker exited. Completed checkpoints retained.", jid)).rowcount
                if changed:
                    event(db, jid, "Recovered job state from released worker lock.")
        except AuditError:
            pass
        row = job(db, jid)
    counts = db.execute("SELECT count(*),count(result) FROM tasks WHERE job=?", (jid,)).fetchone()
    return {"id": jid, "status": row["status"], "created": row["created"], "reason": row["reason"],
            "stop_requested": bool(row["stop"]), "units": counts[0], "checkpointed": counts[1],
            "events": [dict(e) for e in db.execute("SELECT at,message FROM events WHERE job=? ORDER BY rowid", (jid,))]}


def report_for(db, jid):
    row = job(db, jid)
    require(row["status"] == "completed", "A completed job is required.")
    return json.loads(row["report"])

