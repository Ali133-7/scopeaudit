#!/usr/bin/env python3
"""Exercise actual Nmap only on a disposable loopback HTTP listener."""
import json
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Server(ThreadingHTTPServer):
    def handle_error(self, *_):
        pass  # Nmap may close a version-probe connection early.


def command(folder, *args):
    result = subprocess.run([sys.executable, "-B", str(ROOT / "auditctl"),
                             "--state", str(folder / "state"), *map(str, args)],
                            check=True, capture_output=True, text=True)
    return result.stdout.strip()


def main():
    folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("service-demo").resolve()
    folder.mkdir(parents=True, exist_ok=False)
    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    now = datetime.now(timezone.utc)
    cfg = {"version": 1, "authorization": {
        "reference": "LOCAL-SERVICE-DEMO",
        "from": (now - timedelta(minutes=1)).isoformat(),
        "until": (now + timedelta(hours=1)).isoformat()},
        "repos": [], "provider": {"name": "none"},
        "network": {"targets": [{"ip": "127.0.0.1", "ports": [port]}],
                    "methods": ["connect", "version"], "max_rate": 5,
                    "scan_delay_ms": 200, "host_timeout_seconds": 30, "max_retries": 0},
        "limits": {"job_seconds": 100, "task_seconds": 80, "retries": 0}}
    scope = folder / "scope.json"
    scope.write_text(json.dumps(cfg, indent=2) + "\n")
    try:
        command(folder, "validate", scope)
        (folder / "plan.json").write_text(command(folder, "service-plan", scope) + "\n")
        live = command(folder, "service-scan", scope)
        for fmt in ("md", "json", "sarif"):
            command(folder, "export", live, "--format", fmt,
                    "--output", folder / ("live." + fmt))
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    # The second input is synthetic; it demonstrates XML intake, not this listener's version.
    synthetic = (f'<nmaprun scanner="nmap"><host><address addr="127.0.0.1" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="{port}"><state state="open"/>'
        '<service name="http" product="Apache httpd" version="2.4.49">'
        '<cpe>cpe:/a:apache:http_server:2.4.49</cpe></service>'
        '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
    xml = folder / "synthetic-import.xml"
    xml.write_text(synthetic)
    imported = command(folder, "service-import", scope, "--xml", xml, "--fixture")
    for fmt in ("md", "json", "sarif"):
        command(folder, "export", imported, "--format", fmt,
                "--output", folder / ("synthetic-import." + fmt))
    live_report = json.loads((folder / "live.json").read_text())
    print(json.dumps({"live_job": live, "import_job": imported,
                      "open_services": sum(x["state"] == "open" for x in live_report["network_services"]),
                      "directory": str(folder)}))


if __name__ == "__main__":
    main()
