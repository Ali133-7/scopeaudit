#!/usr/bin/env python3
"""Run an authorized workflow only against a disposable local HTTP fixture."""
import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from api_fixture import handler

ROOT = Path(__file__).resolve().parents[1]


class Server(ThreadingHTTPServer):
    def handle_error(self, *_):
        pass  # Nmap may close a service probe connection before a request.


def command(folder, *args):
    result = subprocess.run([sys.executable, "-B", str(ROOT / "auditctl"),
                             "--state", str(folder / "state"), *map(str, args)],
                            check=True, capture_output=True, text=True)
    return result.stdout.strip()


def main():
    folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("workflow-demo").resolve()
    folder.mkdir(parents=True, exist_ok=False)
    server = Server(("127.0.0.1", 0), handler(False))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    origin = "http://127.0.0.1:" + str(port)
    now = datetime.now(timezone.utc)
    repo = folder / "sample"
    repo.mkdir()
    (repo / "client.py").write_text("import requests\nrequests.get('https://example.invalid', verify=False)\n")
    scope = {"version": 1, "authorization": {
        "reference": "LOCAL-WORKFLOW-DEMO",
        "from": (now - timedelta(minutes=1)).isoformat(),
        "until": (now + timedelta(hours=1)).isoformat()},
        "repos": [{"id": "sample", "root": "sample", "directories": ["."],
                   "sources": ["source"]}],
        "provider": {"name": "none"}, "scanners": [],
        "network": {"targets": [{"ip": "127.0.0.1", "ports": [port]}],
                    "methods": ["connect"], "max_rate": 5,
                    "scan_delay_ms": 200, "host_timeout_seconds": 30, "max_retries": 0},
        "web": {"hosts": ["127.0.0.1"], "path_prefixes": ["/fixtures"],
                "max_urls": 10},
        "web_live": {"origin": origin, "paths": ["/fixtures/reflect"],
                     "required_headers": ["x-content-type-options"],
                     "max_requests": 2, "min_interval_ms": 500,
                     "reflect_queries": True, "token_env": "SCOPEAUDIT_OWNER_TOKEN"},
        "workflow": {"target": "127.0.0.1",
                     "stages": ["service_scan", "static", "web_check"],
                     "online_research": False},
        "limits": {"job_seconds": 180, "task_seconds": 80, "retries": 0}}
    scope_path = folder / "scope.json"
    scope_path.write_text(json.dumps(scope, indent=2) + "\n")
    urls = folder / "urls.txt"
    urls.write_text(origin + "/fixtures/reflect?q=private-demo-value\n" +
                    "https://outside.example/fixtures/reflect?q=outside\n")
    os.environ["SCOPEAUDIT_OWNER_TOKEN"] = "owner-demo-token"
    try:
        command(folder, "validate", scope_path)
        (folder / "plan.json").write_text(
            command(folder, "workflow-plan", scope_path, "--target", "127.0.0.1",
                    "--urls", urls) + "\n")
        job = command(folder, "workflow-run", scope_path, "--target", "127.0.0.1",
                      "--urls", urls)
        for fmt in ("md", "json", "sarif"):
            command(folder, "export", job, "--format", fmt,
                    "--output", folder / ("report." + fmt))
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    report = json.loads((folder / "report.json").read_text())
    assert [s["status"] for s in report["workflow_stages"]] == ["completed"] * 3
    assert any(f["repo"] == "web-live" for f in report["findings"])
    assert report["source_counts"]["stage_findings"]["web_check"] >= 1
    assert "private-demo-value" not in (folder / "report.json").read_text()
    print(json.dumps({"job": job, "stages": [s["id"] for s in report["workflow_stages"]],
                      "findings": len(report["findings"]), "directory": str(folder)}))


if __name__ == "__main__":
    main()
