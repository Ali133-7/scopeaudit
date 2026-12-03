"""Bounded DNS and TCP diagnosis for one exact, approved target."""
import socket
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import evidence
from .scope import authorized, require


def plan(cfg):
    authorized(cfg)
    require("web" in cfg and "network" in cfg and len(cfg["network"]["targets"]) == 1,
            "Target check needs one exact web host and one approved IPv4 network target.")
    host = (urlsplit(cfg["web_live"]["origin"]).hostname if "web_live" in cfg
            else cfg["web"]["hosts"][0] if len(cfg["web"]["hosts"]) == 1 else None)
    require(host and host in cfg["web"]["hosts"],
            "Target check needs one exact approved web host.")
    target = cfg["network"]["targets"][0]
    require(len(target["ports"]) <= 4,
            "Target check accepts at most four approved TCP ports.")
    return {"host": host, "approved_ipv4": target["ip"],
            "ports": sorted(target["ports"]),
            "max_attempts_per_port": 1 + cfg["network"]["max_retries"],
            "connect_timeout_seconds": 4}


def probe(cfg, signature):
    selected = plan(cfg)
    host, ip = selected["host"], selected["approved_ipv4"]
    checked_at = datetime.now(timezone.utc).isoformat()
    try:
        addresses = sorted({row[4][0] for row in socket.getaddrinfo(
            host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)})
    except OSError:
        addresses = []
    dns_status = ("unavailable" if not addresses else "mismatch" if ip not in addresses
                  else "partial_match" if addresses != [ip] else "match")
    rows = []
    if ip in addresses:
        for port in selected["ports"]:
            attempts = 0
            for attempt in range(selected["max_attempts_per_port"]):
                authorized(cfg)
                attempts += 1
                try:
                    with socket.create_connection((ip, port), timeout=4):
                        status = "open"
                except (TimeoutError, socket.timeout):
                    status = "timeout"
                except ConnectionRefusedError:
                    status = "refused"
                except OSError:
                    status = "network_error"
                if status != "timeout" or attempt + 1 == selected["max_attempts_per_port"]:
                    break
                time.sleep(0.5)
            rows.append({"ip": ip, "port": port, "status": status, "attempts": attempts,
                         "evidence_id": "connect-" + evidence.key(signature, ip, port, status,
                                                                  attempts)[:24]})
    summary = ("DNS did not return an IPv4 address; no TCP check was sent."
               if dns_status == "unavailable" else
               "Current DNS does not include the approved IPv4 address; no TCP check was sent."
               if dns_status == "mismatch" else
               "At least one approved TCP port completed a connection; application behavior remains untested."
               if any(row["status"] == "open" for row in rows) else
               "No approved TCP port completed a connection; application findings cannot be inferred.")
    return {"version": "1.0.0", "checked_at": checked_at, "scope_sha256": signature,
            **selected, "resolved_ipv4": addresses, "dns_status": dns_status,
            "port_checks": rows, "summary": summary,
            "next_step": ("Review DNS and the authorized exact IP before any further request."
                          if dns_status in {"unavailable", "mismatch"} else
                          "Review the approved web plan before sending HTTP requests."
                          if any(row["status"] == "open" for row in rows) else
                          "Confirm target availability with its owner; rerun this bounded check later under a current scope.")}
