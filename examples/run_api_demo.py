#!/usr/bin/env python3
"""Generate a complete weak/fixed API demo using only a loopback fixture."""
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


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python examples/run_api_demo.py NEW_OUTPUT_DIRECTORY")
    dest = Path(sys.argv[1]).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit("Choose a new, empty output directory.")
    dest.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(False))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = json.loads((EXAMPLES / "api-scope.json").read_text(encoding="utf-8"))
        now = datetime.now(timezone.utc)
        cfg["authorization"] = {"reference": "LOCAL-LOOPBACK-API-DEMO",
                                "from": (now - timedelta(minutes=1)).isoformat(),
                                "until": (now + timedelta(hours=1)).isoformat()}
        cfg["repos"][0]["root"] = str(EXAMPLES)
        cfg["dynamic"]["base_url"] = f"http://127.0.0.1:{server.server_port}"
        scope = dest / "scope.json"
        scope.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        env = {**os.environ, "SCOPEAUDIT_OWNER_TOKEN": "owner-demo-token",
               "SCOPEAUDIT_PEER_TOKEN": "peer-demo-token"}
        command = [sys.executable, "-I", str(ROOT / "auditctl"), "--state", str(dest / "state")]

        def audit(*args):
            result = subprocess.run(command + list(args), env=env, text=True,
                                    capture_output=True, timeout=60)
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or "Audit command failed.")
            return result.stdout

        audit("validate", str(scope))
        (dest / "coverage-planned.json").write_text(audit("api-coverage", str(scope),
            "--repo", "fixture-api", "--file", "openapi.yaml"), encoding="utf-8")
        before = audit("api-test", str(scope)).strip()
        for fmt in ("md", "json", "sarif"):
            (dest / f"before.{fmt}").write_text(audit("export", before, "--format", fmt), encoding="utf-8")
        (dest / "coverage-before.json").write_text(audit("api-coverage", str(scope),
            "--repo", "fixture-api", "--file", "openapi.yaml", "--job", before), encoding="utf-8")
        server.RequestHandlerClass = handler(True)
        after = audit("api-test", str(scope)).strip()
        for fmt in ("md", "json", "sarif"):
            (dest / f"after.{fmt}").write_text(audit("export", after, "--format", fmt), encoding="utf-8")
        (dest / "coverage-after.json").write_text(audit("api-coverage", str(scope),
            "--repo", "fixture-api", "--file", "openapi.yaml", "--job", after), encoding="utf-8")
        (dest / "comparison.json").write_text(audit("compare", before, after), encoding="utf-8")
        for path in dest.iterdir():
            if path.is_file():
                content = path.read_text(encoding="utf-8")
                if "owner-demo-token" in content or "peer-demo-token" in content:
                    raise RuntimeError("Demo token leaked into output.")
        print(json.dumps({"before": before, "after": after,
                          "output": str(dest), "origin": cfg["dynamic"]["base_url"]}))
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
