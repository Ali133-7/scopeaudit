#!/usr/bin/env python3
"""Run the read-only web workflow against a disposable loopback service."""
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


def command(folder, *args):
    result = subprocess.run([sys.executable, "-B", str(ROOT / "auditctl"),
                             "--state", str(folder / "state"), *map(str, args)],
                            check=True, capture_output=True, text=True)
    return result.stdout.strip()


def start(port, fixed):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler(fixed))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop(server, thread):
    server.shutdown()
    server.server_close()
    thread.join()


def main():
    folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("web-check-demo").resolve()
    folder.mkdir(parents=True, exist_ok=False)
    server, thread = start(0, False)
    port = server.server_port
    origin = "http://127.0.0.1:" + str(port)
    now = datetime.now(timezone.utc)
    scope = {"version": 1, "authorization": {
        "reference": "LOCAL-LOOPBACK-DEMO",
        "from": (now - timedelta(minutes=1)).isoformat(),
        "until": (now + timedelta(hours=1)).isoformat()},
        "repos": [], "provider": {"name": "none"},
        "web": {"hosts": ["127.0.0.1"], "path_prefixes": ["/fixtures"], "max_urls": 10},
        "web_live": {"origin": origin,
                     "paths": ["/fixtures/reflect", "/fixtures/headers"],
                     "required_headers": ["x-content-type-options", "referrer-policy"],
                     "max_requests": 3, "min_interval_ms": 500,
                     "reflect_queries": True, "token_env": "SCOPEAUDIT_OWNER_TOKEN"},
        "limits": {"job_seconds": 30, "task_seconds": 20, "retries": 0}}
    scope_path = folder / "scope.json"
    scope_path.write_text(json.dumps(scope, indent=2) + "\n")
    urls_path = folder / "urls.txt"
    urls_path.write_text("\n".join([
        origin + "/fixtures/reflect?q=private-inventory-value&token=never-replay",
        origin + "/fixtures/headers",
        "https://outside.example/fixtures/headers",
    ]) + "\n")
    os.environ["SCOPEAUDIT_OWNER_TOKEN"] = "owner-demo-token"
    try:
        command(folder, "validate", scope_path)
        plan = json.loads(command(folder, "web-check-plan", scope_path, "--urls", urls_path))
        (folder / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
        before = command(folder, "web-check", scope_path, "--urls", urls_path)
        for fmt in ("md", "json", "sarif"):
            command(folder, "export", before, "--format", fmt,
                    "--output", folder / ("before." + fmt))
    finally:
        stop(server, thread)
    server, thread = start(port, True)
    try:
        after = command(folder, "web-check", scope_path, "--urls", urls_path)
        for fmt in ("md", "json", "sarif"):
            command(folder, "export", after, "--format", fmt,
                    "--output", folder / ("after." + fmt))
        (folder / "comparison.json").write_text(
            command(folder, "compare", before, after) + "\n")
    finally:
        stop(server, thread)
    weak = json.loads((folder / "before.json").read_text())
    fixed = json.loads((folder / "after.json").read_text())
    print(json.dumps({"before_job": before, "after_job": after,
                      "before_findings": len(weak["findings"]),
                      "after_findings": len(fixed["findings"]),
                      "resolved": len(json.loads((folder / "comparison.json").read_text())["resolved"]),
                      "directory": str(folder)}))


if __name__ == "__main__":
    main()
