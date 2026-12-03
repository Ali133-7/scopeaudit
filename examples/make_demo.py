"""Create a new, private local-only fixture and a 24-hour grant for its files."""
import argparse
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path


def create(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    repo = folder / "repository"
    files = {
        "review/app.py": 'import requests\n\nTOKEN = "fixture-only-71FDs9K5"\nrequests.get("https://example.invalid", verify=False)\n',
        "review/requirements.txt": "Flask==2.2.4\nrequests>=2\n",
        "review/Dockerfile": "FROM scratch\nUSER root\n",
        "review/compose.yaml": "services:\n  web:\n    image: example\n    privileged: true\n",
        "review/.github/workflows/test.yml": "name: demo\npermissions: write-all\njobs: {}\n",
        "review/openapi.yaml": "openapi: 3.0.3\ninfo: {title: Fixture, version: '1'}\nservers:\n  - url: http://example.invalid\npaths: {}\n",
        "excluded/private.py": 'PASSWORD = "outside-fixture-sentinel"\n',
    }
    def result(uri):
        return {"ruleId": "B501", "message": {"text": "raw-import-sentinel"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 4}}}]}
    files["review/scan.sarif"] = json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Bandit"}}, "results": [result("review/app.py"), result("excluded/private.py")]}]})
    for name, value in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
    git = ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "-c", "user.name=ScopeAudit Fixture",
           "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false"]
    env = {"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    for args in (["init", "-q", "--template="], ["add", "--", "review", "excluded"],
                 ["commit", "-qm", "Add local review fixture"]):
        subprocess.run([*git, *args], check=True, env=env)
    t = datetime.now(timezone.utc)
    scope = {"version": 1, "authorization": {"reference": "LOCAL-GENERATED-FIXTURE",
             "from": (t - timedelta(seconds=1)).isoformat(), "until": (t + timedelta(days=1)).isoformat()},
             "repos": [{"id": "demo", "root": "repository", "directories": ["review"],
                        "sources": ["source", "dependencies", "ci", "docker", "openapi", "reports"],
                        "reports": ["review/scan.sarif"]}], "pypi": False, "provider": {"name": "none"},
             "limits": {"task_seconds": 90, "job_seconds": 3600, "retries": 1}}
    target = folder / "scope.json"
    target.write_text(json.dumps(scope, indent=2) + "\n", encoding="utf-8")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path)
    print(create(parser.parse_args().new_directory))

