#!/usr/bin/env python3
"""Exercise Nmap -> approved OpenAPI cases -> unified reports on loopback."""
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
EXAMPLES = Path(__file__).resolve().parent


class Server(ThreadingHTTPServer):
    def handle_error(self, *_):
        pass  # TCP inventory probes can close without sending HTTP.


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python examples/run_api_workflow_demo.py NEW_OUTPUT_DIRECTORY")
    dest = Path(sys.argv[1]).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit("Choose a new, empty output directory.")
    dest.mkdir(parents=True, exist_ok=True)
    server = Server(("127.0.0.1", 0), handler(False))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = json.loads((EXAMPLES / "api-workflow-scope.json").read_text(encoding="utf-8"))
        now = datetime.now(timezone.utc)
        cfg["authorization"] = {"reference": "LOCAL-API-WORKFLOW-DEMO",
                                "from": (now - timedelta(minutes=1)).isoformat(),
                                "until": (now + timedelta(hours=1)).isoformat()}
        cfg["repos"][0]["root"] = str(EXAMPLES)
        cfg["dynamic"]["base_url"] = f"http://127.0.0.1:{server.server_port}"
        cfg["network"]["targets"][0]["ports"] = [server.server_port]
        scope = dest / "scope.json"
        scope.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        env = {**os.environ, "SCOPEAUDIT_OWNER_TOKEN": "owner-demo-token",
               "SCOPEAUDIT_PEER_TOKEN": "peer-demo-token"}
        command = [sys.executable, "-B", str(ROOT / "auditctl"),
                   "--state", str(dest / "state")]

        def audit(*args):
            result = subprocess.run(command + list(args), env=env, text=True,
                                    capture_output=True, timeout=150)
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or "Audit command failed.")
            return result.stdout.strip()

        audit("validate", str(scope))
        (dest / "plan.json").write_text(audit("workflow-plan", str(scope)) + "\n", encoding="utf-8")
        before = audit("workflow-run", str(scope))
        for fmt in ("md", "json", "sarif"):
            audit("export", before, "--format", fmt, "--output", str(dest / ("before." + fmt)))
        before_report = json.loads((dest / "before.json").read_text(encoding="utf-8"))
        api_job = next(stage["job"] for stage in before_report["workflow_stages"]
                       if stage["id"] == "api_auto")
        for fmt in ("md", "json"):
            (dest / ("risk-map." + fmt)).write_text(
                audit("api-risk-map", str(scope), "--repo", "fixture-api", "--file",
                      "openapi.yaml", "--job", api_job, "--format", fmt) + "\n",
                encoding="utf-8")
        server.RequestHandlerClass = handler(True)
        after = audit("workflow-run", str(scope))
        for fmt in ("md", "json", "sarif"):
            audit("export", after, "--format", fmt, "--output", str(dest / ("after." + fmt)))
        comparison = json.loads(audit("compare", before, after))
        (dest / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n", encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    weak = json.loads((dest / "before.json").read_text(encoding="utf-8"))
    fixed = json.loads((dest / "after.json").read_text(encoding="utf-8"))
    assert [stage["id"] for stage in weak["workflow_stages"]] == ["service_scan", "api_auto"]
    assert all(stage["status"] == "completed" for stage in weak["workflow_stages"])
    assert (len(weak["findings"]), len(fixed["findings"])) == (7, 0)
    assert (weak["requests"], fixed["requests"]) == (15, 15)
    assert len(comparison["resolved"]) == 7
    assert weak["autonomous_plan"]["request_cost"] == 15
    assert len(weak["risk_map"]["api_risks"]) == 10
    assert any(row["outcome"] == "unassessed" for row in weak["risk_map"]["api_risks"])
    assert any(row["reason"].startswith("Declared manual review")
               for row in weak["inventory"]["skipped"])
    for path in dest.iterdir():
        if path.is_file():
            content = path.read_text(encoding="utf-8")
            assert "owner-demo-token" not in content and "peer-demo-token" not in content
    print(json.dumps({"before_job": before, "after_job": after,
                      "weak_findings": len(weak["findings"]),
                      "resolved": len(comparison["resolved"]), "directory": str(dest)}))


if __name__ == "__main__":
    main()
