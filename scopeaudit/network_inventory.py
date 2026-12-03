"""Exact-address TCP service inventory and bounded Nmap XML intake."""
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import evidence, jobs, reports
from .scope import AuditError, authorized, load_scope, redact, require

ENGINE = "1.9.0-service-scan"
IMPORT_ENGINE = "1.9.0-service-import"
PINNED = "7.94"
PROJECT = Path(__file__).resolve().parents[1]
TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+:/-]{0,100}")
CPE = re.compile(r"cpe:(?:/[aho]:|2\.3:[aho]:)[A-Za-z0-9._+:/~*-]{3,180}")


def validate_config(policy):
    require(isinstance(policy, dict) and set(policy) == {
        "targets", "methods", "max_rate", "scan_delay_ms", "host_timeout_seconds", "max_retries"},
        "Invalid network inventory policy.")
    targets = policy["targets"]
    require(isinstance(targets, list) and 1 <= len(targets) <= 4,
            "Choose 1–4 exact IPv4 targets.")
    seen, count = set(), 0
    for target in targets:
        require(isinstance(target, dict) and set(target) == {"ip", "ports"},
                "Each network target needs an exact IPv4 address and TCP ports.")
        try:
            address = ipaddress.IPv4Address(target["ip"])
        except (ValueError, TypeError, ipaddress.AddressValueError):
            raise AuditError("Use exact IPv4 addresses; CIDR, names and ranges are not accepted.") from None
        require(str(address) == target["ip"] and not address.is_multicast and
                not address.is_unspecified and str(address) != "255.255.255.255" and
                str(address) not in seen, "Duplicate or unsupported network target.")
        seen.add(str(address))
        ports = target["ports"]
        require(isinstance(ports, list) and 1 <= len(ports) <= 64 and
                len(set(ports)) == len(ports) and
                all(type(port) is int and 1 <= port <= 65535 for port in ports),
                "Use 1–64 unique TCP ports per target.")
        count += len(ports)
    require(count <= 128, "Network inventory exceeds 128 target-port pairs.")
    methods = policy["methods"]
    require(isinstance(methods, list) and methods in (["connect"], ["connect", "version"]),
            "Methods must be connect, optionally followed by light version detection.")
    require(type(policy["max_rate"]) is int and 1 <= policy["max_rate"] <= 20 and
            type(policy["scan_delay_ms"]) is int and 100 <= policy["scan_delay_ms"] <= 2000 and
            type(policy["host_timeout_seconds"]) is int and
            10 <= policy["host_timeout_seconds"] <= 300 and
            type(policy["max_retries"]) is int and 0 <= policy["max_retries"] <= 1,
            "Invalid network rate, delay, timeout or retry limit.")


def plan(cfg):
    authorized(cfg)
    require("network" in cfg, "Add an approved network inventory policy.")
    policy = cfg["network"]
    validate_config(policy)
    methods = policy["methods"]
    return {"targets": [{"ip": t["ip"], "ports": sorted(t["ports"]),
                         "connect_cost": len(t["ports"]),
                         "version_ceiling": len(t["ports"]) if "version" in methods else 0}
                        for t in policy["targets"]],
            "methods": methods, "max_rate": policy["max_rate"],
            "scan_delay_ms": policy["scan_delay_ms"],
            "host_timeout_seconds": policy["host_timeout_seconds"],
            "max_retries": policy["max_retries"],
            "nmap_version": PINNED,
            "notes": ["TCP connect only; no CIDR, DNS expansion, OS guessing, or user-selected NSE scripts. Nmap may run version-category scripts with -sV.",
                      "Light version probes can send multiple service-specific requests; the packet-rate cap is not a strict version-probe cap."]}


def binary():
    system = Path("/usr/bin/nmap")
    local = PROJECT / ".tools" / "nmap" / "usr" / "bin" / "nmap"
    target = local if local.is_file() else system
    require(target.is_file() and os.access(target, os.X_OK),
            "Pinned Nmap is absent. Install the documented Ubuntu package or local tool set.")
    env = {"PATH": "/usr/bin:/bin", "LANG": "C"}
    if target == local:
        env["NMAPDIR"] = str(PROJECT / ".tools" / "nmap" / "usr" / "share" / "nmap")
        lib = PROJECT / ".tools" / "nmap" / "usr" / "lib" / "x86_64-linux-gnu"
        env["LD_LIBRARY_PATH"] = str(lib) + ":" + str(lib / "blas")
    try:
        result = subprocess.run([str(target), "--version"], capture_output=True,
                                timeout=5, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired):
        raise AuditError("Pinned Nmap executable could not be checked.") from None
    require(result.returncode == 0 and result.stdout.startswith(
        ("Nmap version " + PINNED).encode()), "Unexpected Nmap version.")
    return str(target), env


def parse_xml(raw, policy, method="operator-supplied", target=None):
    require(isinstance(raw, bytes) and len(raw) <= 2 * 1024 * 1024,
            "Nmap XML exceeds 2 MiB or declares entities.")
    # Nmap itself emits this empty declaration. No other DTD or entity is accepted.
    raw = raw.replace(b"<!DOCTYPE nmaprun>", b"", 1)
    require(b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper(),
            "Nmap XML exceeds 2 MiB or declares entities.")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        raise AuditError("Invalid Nmap XML.") from None
    require(root.tag == "nmaprun" and root.get("scanner") == "nmap", "Expected Nmap XML output.")
    finished = root.find("./runstats/finished")
    require(finished is not None and finished.get("exit") == "success",
            "Nmap XML is incomplete or the scan did not finish successfully.")
    allowed = {item["ip"]: set(item["ports"]) for item in policy["targets"]}
    digest = hashlib.sha256(raw).hexdigest()
    services, skipped = [], []
    observed = set()
    hosts = root.findall("./host")
    require(len(hosts) <= 256, "Nmap XML host limit exceeded.")
    for host in hosts:
        addresses = [a.get("addr") for a in host.findall("./address") if a.get("addrtype") == "ipv4"]
        if len(addresses) != 1 or addresses[0] not in allowed or target and addresses[0] != target:
            skipped.append({"repo": "network", "path": "unapproved host", "reason": "Host outside exact network allowlist."})
            continue
        ip = addresses[0]
        for port in host.findall("./ports/port"):
            try:
                number = int(port.get("portid", ""))
            except ValueError:
                skipped.append({"repo": "network", "path": ip, "reason": "Invalid port in XML."})
                continue
            if port.get("protocol") != "tcp" or number not in allowed[ip]:
                skipped.append({"repo": "network", "path": ip,
                                "reason": "Port or protocol outside exact TCP allowlist."})
                continue
            if (ip, number) in observed:
                raise AuditError("Duplicate target-port record in Nmap XML.")
            observed.add((ip, number))
            state = port.find("./state")
            status = state.get("state") if state is not None else "unknown"
            require(status in {"open", "closed", "filtered", "open|filtered", "unknown"},
                    "Unexpected Nmap port state.")
            service = port.find("./service")
            def safe(value):
                return value if isinstance(value, str) and TEXT.fullmatch(value) and redact(value) == value else None
            name = safe(service.get("name")) if service is not None else None
            product = safe(service.get("product")) if service is not None else None
            version = safe(service.get("version")) if service is not None else None
            cpes = sorted({c.text for c in service.findall("./cpe") if c.text and
                           CPE.fullmatch(c.text) and redact(c.text) == c.text}) if service is not None else []
            facts = {"ip": ip, "port": number, "protocol": "tcp", "state": status,
                     "service": name, "product": product, "version": version, "cpes": cpes}
            services.append({**facts, "method": method,
                             "evidence_id": "nmap-" + evidence.key(digest, facts)[:24],
                             "source_sha256": digest})
    require(len(services) <= 128, "Nmap XML port limit exceeded.")
    return services, skipped, digest


def _scan_one(policy, target):
    executable, env = binary()
    ip, ports = target["ip"], sorted(target["ports"])
    base = [executable, "-sT", "-Pn", "-n", "--max-rate", str(policy["max_rate"]),
            "--scan-delay", str(policy["scan_delay_ms"]) + "ms", "--max-retries",
            str(policy["max_retries"]), "--host-timeout",
            str(policy["host_timeout_seconds"]) + "s", "-p", ",".join(map(str, ports)),
            "-oX", "-", ip]

    def invoke(args, method):
        try:
            done = subprocess.run(args, capture_output=True, timeout=policy["host_timeout_seconds"] + 10,
                                  check=False, env=env)
        except (OSError, subprocess.TimeoutExpired):
            raise AuditError("Nmap target deadline or executable failure.") from None
        require(done.returncode == 0, "Nmap returned an error; review local installation or target reachability.")
        rows, skipped, digest = parse_xml(done.stdout, policy, method, ip)
        return rows, skipped, digest

    first, skipped, first_hash = invoke(base, "connect")
    if not first:
        skipped.append({"repo": "network", "path": ip,
                        "reason": "Nmap returned no approved TCP port records; review target reachability."})
    result = {row["port"]: row for row in first}
    open_ports = sorted(row["port"] for row in first if row["state"] == "open")
    hashes = [first_hash]
    if "version" in policy["methods"] and open_ports:
        args = base.copy()
        args[args.index("-p") + 1] = ",".join(map(str, open_ports))
        args.insert(1, "--version-light")
        args.insert(1, "-sV")
        second, second_skipped, digest = invoke(args, "version-light")
        hashes.append(digest)
        skipped.extend(second_skipped)
        for row in second:
            if row["port"] in result:
                result[row["port"]] = row
    elif "version" in policy["methods"]:
        skipped.append({"repo": "network", "path": ip,
                        "reason": "Light version phase skipped because no approved TCP port was open."})
    return {"services": list(result.values()), "skipped": skipped,
            "sha256": hashlib.sha256("".join(hashes).encode()).hexdigest()}


def _report(cfg, signature, jid, started, services, skipped, scanned, notes, engine):
    policy = jobs.digest(json.dumps([cfg["network"], ENGINE], sort_keys=True).encode())
    states = {name: sum(row["state"] == name for row in services)
              for name in ("open", "closed", "filtered", "open|filtered", "unknown")}
    from .service_advisories import cpe23
    next_checks = []
    live = urlsplit(cfg.get("web_live", {}).get("origin", ""))
    live_port = live.port or (443 if live.scheme == "https" else 80)
    for service in services:
        if service["state"] != "open":
            continue
        location = service["ip"] + "/tcp/" + str(service["port"])
        if any(cpe23(cpe) for cpe in service["cpes"]):
            next_checks.append({"path": location, "type": "public_advisory",
                                "status": "opt_in", "reason":
                                "A versioned CPE permits an explicit public NVD candidate lookup."})
        else:
            next_checks.append({"path": location, "type": "version_review",
                                "status": "manual_required", "reason":
                                "No exact versioned CPE; verify the installed product and build locally."})
        if service["service"] in {"http", "https", "ssl/http", "http-proxy"}:
            ready = (live.hostname == service["ip"] and live_port == service["port"])
            next_checks.append({"path": location, "type": "web_review",
                                "status": "policy_ready" if ready else "needs_web_scope",
                                "reason": ("An exact web_live origin matches this service; review its URL list and paths before web-check."
                                           if ready else "A separate exact web_live policy and URL list are required before web-check.")})
    return {"version": "1.9.0", "job": jid,
            "authorization": redact(cfg["authorization"]["reference"]),
            "started": started, "finished": datetime.now(timezone.utc).isoformat(),
            "policy": policy, "scope_sha256": signature,
            "scanners": {"nmap": PINNED if engine == ENGINE else "operator-supplied XML"},
            "files": len(scanned), "inventory": {"scanned": scanned, "skipped": skipped},
            "notes": notes + ["An open port or service banner is inventory, not proof of vulnerability."],
            "source_counts": {"network_port_states": states},
            "network_services": sorted(services, key=lambda r: (r["ip"], r["port"])),
            "next_checks": next_checks,
            "findings": []}


def _save(db, state, jid, report):
    for fmt in ("md", "json", "sarif"):
        reports.save(state / "reports" / jid / ("report." + fmt), reports.render(report, fmt))
    with db:
        db.execute("UPDATE jobs SET status='completed',report=?,reason=NULL WHERE id=?",
                   (json.dumps(report), jid))
        jobs.event(db, jid, "Scoped TCP service inventory completed.")


def run(db, state, scope_path, jid=None, resume=False):
    cfg, signature = load_scope(scope_path)
    planned = plan(cfg)
    if jid is None:
        jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            row = jobs.job(db, jid)
            require(row["status"] in {"queued", "running", "paused", "interrupted"},
                    "Network job is terminal. Start a fresh job.")
            engine = db.execute("SELECT engine FROM job_versions WHERE job=?", (jid,)).fetchone()
            require(engine is None or engine[0] == ENGINE, "Job belongs to another scanner.")
            require(row["hash"] in (None, signature), "Network scope changed. Start a fresh job.")
            existing = db.execute("SELECT count(*) FROM tasks WHERE job=?", (jid,)).fetchone()[0]
            with db:
                db.execute("INSERT OR IGNORE INTO job_versions VALUES(?,?)", (jid, ENGINE))
                if not existing:
                    for seq, target in enumerate(planned["targets"]):
                        db.execute("INSERT INTO tasks(job,seq,meta) VALUES(?,?,?)",
                                   (jid, seq, json.dumps(target)))
                db.execute("UPDATE jobs SET status='running',hash=?,stop=?,reason=NULL WHERE id=?",
                           (signature, 0 if resume else row["stop"], jid))
                jobs.event(db, jid, "Exact-address TCP inventory started.")
            deadline = time.monotonic() + cfg["limits"]["job_seconds"]

            def guard():
                authorized(cfg)
                require(jobs.digest(Path(scope_path).read_bytes()) == signature,
                        "Network scope changed or was revoked.")
                if jobs.job(db, jid)["stop"]:
                    raise jobs.Paused("Stopped by operator. Completed targets retained.")
                require(time.monotonic() < deadline, "Network job deadline exceeded.")

            for task in db.execute("SELECT seq,meta,result FROM tasks WHERE job=? ORDER BY seq", (jid,)):
                guard()
                if task["result"] is not None:
                    continue
                target = json.loads(task["meta"])
                result = jobs.bounded(_scan_one, (cfg["network"], target), guard,
                                      min(cfg["limits"]["task_seconds"],
                                          max(1, deadline - time.monotonic())))
                with db:
                    db.execute("UPDATE tasks SET result=? WHERE job=? AND seq=?",
                               (json.dumps(result), jid, task["seq"]))
                    jobs.event(db, jid, "One approved target checkpointed.")
            guard()
            services, skipped, scanned = [], [], []
            for task in db.execute("SELECT meta,result FROM tasks WHERE job=? ORDER BY seq", (jid,)):
                meta, result = json.loads(task["meta"]), json.loads(task["result"])
                services.extend(result["services"])
                skipped.extend(result["skipped"])
                scanned.append({"repo": "network", "path": meta["ip"], "sha256": result["sha256"],
                                "ports": meta["ports"]})
            report = _report(cfg, signature, jid, row["created"], services, skipped, scanned,
                             ["Exact IPv4 and TCP port allowlists; no user-selected NSE or OS fingerprinting requested. Light version detection may invoke Nmap version-category scripts."], ENGINE)
            guard()
            _save(db, state, jid, report)
            return jid
    except jobs.Paused as error:
        with db:
            db.execute("UPDATE jobs SET status='paused',reason=? WHERE id=?", (str(error), jid))
            jobs.event(db, jid, str(error))
        raise
    except KeyboardInterrupt:
        with db:
            db.execute("UPDATE jobs SET status='interrupted',reason=? WHERE id=?",
                       ("Interrupted; completed targets retained.", jid))
            jobs.event(db, jid, "Network inventory interrupted.")
        raise
    except (AuditError, OSError) as error:
        message = str(error) if isinstance(error, AuditError) else "Network input or state unavailable."
        with db:
            db.execute("UPDATE jobs SET status='failed',reason=? WHERE id=?", (message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None


def _read_xml(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                    info.st_size <= 2 * 1024 * 1024,
                    "Nmap XML must be one regular file of at most 2 MiB.")
            return stream.read(2 * 1024 * 1024 + 1)
    except OSError:
        raise AuditError("Nmap XML unavailable or linked.") from None


def import_run(db, state, scope_path, xml_path, fixture=False):
    cfg, signature = load_scope(scope_path)
    plan(cfg)
    jid = jobs.create(db, scope_path)
    try:
        with jobs.lock(state, jid):
            with db:
                db.execute("INSERT INTO job_versions VALUES(?,?)", (jid, IMPORT_ENGINE))
                db.execute("UPDATE jobs SET status='running',hash=? WHERE id=?", (signature, jid))
            raw = _read_xml(xml_path)
            services, skipped, digest = parse_xml(raw, cfg["network"])
            require(load_scope(scope_path)[1] == signature, "Network scope changed during import.")
            report = _report(cfg, signature, jid, jobs.job(db, jid)["created"], services, skipped,
                             [{"repo": "network", "path": "operator-supplied Nmap XML",
                               "sha256": digest}],
                             ["Imported Nmap XML is untrusted data; execution flags and NSE output were ignored."] +
                             (["Synthetic fixture input: the reported version was not observed on a live service."]
                              if fixture else []),
                             IMPORT_ENGINE)
            report["synthetic_input"] = bool(fixture)
            _save(db, state, jid, report)
            return jid
    except (AuditError, OSError) as error:
        message = str(error) if isinstance(error, AuditError) else "Network import unavailable."
        with db:
            db.execute("UPDATE jobs SET status='failed',reason=? WHERE id=?", (message, jid))
            jobs.event(db, jid, message)
        raise AuditError(message) from None
