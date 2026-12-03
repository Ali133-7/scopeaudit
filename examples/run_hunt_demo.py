#!/usr/bin/env python3
"""Exercise Nmap → exact-seed links → bounded web checks on loopback only."""
import json
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]


class Fixture(BaseHTTPRequestHandler):
    fixed = False
    seen = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.seen.append(self.path)
        route = urlsplit(self.path).path
        if route == "/demo/start":
            status, body = 200, (
                '<a href="/demo/reflect?q=private-demo-value&token=never-send">approved</a>'
                '<a href="/demo/needs-approval">candidate</a>'
                '<a href="https://outside.example/demo/reflect">other origin</a>')
        elif route == "/demo/reflect":
            status = 200
            value = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            body = escape(value) if self.fixed else value
        else:
            status, body = 404, "missing"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        if self.fixed:
            self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)


class Server(ThreadingHTTPServer):
    def handle_error(self, *_):
        pass  # A TCP inventory probe may close without an HTTP request.


def command(folder, *args):
    result = subprocess.run([sys.executable, "-B", str(ROOT / "auditctl"),
                             "--state", str(folder / "state"), *map(str, args)],
                            check=True, capture_output=True, text=True)
    return result.stdout.strip()


def main():
    folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("hunt-demo").resolve()
    folder.mkdir(parents=True, exist_ok=False)
    Fixture.fixed = False
    Fixture.seen = []
    server = Server(("127.0.0.1", 0), Fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    origin = "http://127.0.0.1:" + str(port)
    now = datetime.now(timezone.utc)
    scope = {"version": 1, "authorization": {
        "reference": "LOCAL-HUNT-DEMO",
        "from": (now - timedelta(minutes=1)).isoformat(),
        "until": (now + timedelta(hours=1)).isoformat()},
        "repos": [], "provider": {"name": "none"},
        "network": {"targets": [{"ip": "127.0.0.1", "ports": [port]}],
                    "methods": ["connect"], "max_rate": 5,
                    "scan_delay_ms": 200, "host_timeout_seconds": 30, "max_retries": 0},
        "web": {"hosts": ["127.0.0.1"], "path_prefixes": ["/demo"],
                "max_urls": 10},
        "web_live": {"origin": origin, "paths": ["/demo/start", "/demo/reflect"],
                     "required_headers": ["x-content-type-options"],
                     "max_requests": 3, "min_interval_ms": 500,
                     "reflect_queries": True},
        "discovery": {"seed_paths": ["/demo/start"], "max_requests": 1,
                      "max_links": 10, "min_interval_ms": 500},
        "workflow": {"target": "127.0.0.1",
                     "stages": ["service_scan", "web_discover", "web_check"],
                     "online_research": False},
        "limits": {"job_seconds": 120, "task_seconds": 80, "retries": 0}}
    scope_path = folder / "scope.json"
    scope_path.write_text(json.dumps(scope, indent=2) + "\n")
    try:
        command(folder, "validate", scope_path)
        (folder / "plan.json").write_text(command(folder, "workflow-plan", scope_path) + "\n")
        before = command(folder, "workflow-run", scope_path)
        for fmt in ("md", "json", "sarif"):
            command(folder, "export", before, "--format", fmt,
                    "--output", folder / ("before." + fmt))
        Fixture.fixed = True
        after = command(folder, "workflow-run", scope_path)
        for fmt in ("md", "json", "sarif"):
            command(folder, "export", after, "--format", fmt,
                    "--output", folder / ("after." + fmt))
        comparison = json.loads(command(folder, "compare", before, after))
        (folder / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    weak = json.loads((folder / "before.json").read_text())
    fixed = json.loads((folder / "after.json").read_text())
    assert [s["id"] for s in weak["workflow_stages"]] == [
        "service_scan", "web_discover", "web_check"]
    assert len(weak["findings"]) == len(comparison["resolved"]) == 3
    assert not fixed["findings"]
    assert not any("needs-approval" in item for item in Fixture.seen)
    for report_file in folder.glob("*.json"):
        content = report_file.read_text()
        assert "private-demo-value" not in content and "never-send" not in content
    print(json.dumps({"before_job": before, "after_job": after,
                      "weak_findings": len(weak["findings"]),
                      "resolved": len(comparison["resolved"]),
                      "directory": str(folder)}))


if __name__ == "__main__":
    main()
