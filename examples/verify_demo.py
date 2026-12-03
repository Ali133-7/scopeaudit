"""Run the three local acceptance scenarios. Use a new output directory."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile
from make_demo import create

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--online", action="store_true")
    p.add_argument("--ollama", metavar="MODEL")
    args = p.parse_args()
    root = args.directory.resolve()
    scope = create(root)
    repo = root / "repository"
    cfg = json.loads(scope.read_text())
    cfg["repos"][0].update(directories=["review"], sources=["source","dependencies","ci"], reports=[],
                           ci_permissions={"review/.github/workflows/test.yml":{"build":{"contents":"read"}}})
    cfg["public_packages"] = ["npm/semver"]
    if args.ollama:
        cfg["provider"] = {"name":"ollama","model":args.ollama,"timeout_seconds":240}
    scope.write_text(json.dumps(cfg))
    app = repo/"review/app.py"
    ci = repo/"review/.github/workflows/test.yml"
    lock = repo/"review/package-lock.json"
    # These are files the generator created in this fresh fixture.
    (repo/"review/requirements.txt").write_text("")
    app.write_text('import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n')
    ci.write_text("name: demo\njobs:\n  build:\n    permissions: write-all\n    runs-on: ubuntu-latest\n")
    def write_lock(v):
        lock.write_text(json.dumps({"name":"demo","version":"1.0.0","lockfileVersion":3,
            "packages":{"":{"name":"demo","dependencies":{"semver":v}},"node_modules/semver":{"version":v}}},indent=2))
    write_lock("7.5.1")
    db = root / "demo-db/osv-scalibr/npm"
    db.mkdir(parents=True)
    with zipfile.ZipFile(db/"all.zip","w") as z:
        z.write(Path(__file__).with_name("semver-advisory.json"),"GHSA-c2qf-rxjj-qqgw.json")
    env = {**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY":str(root/"demo-db")}
    def audit(*args):
        return subprocess.check_output([sys.executable,"-I",str(Path(__file__).resolve().parents[1]/"auditctl"),
                "--state",str(root/"state"),*map(str,args)],text=True,env=env)
    def commit(message):
        subprocess.run(["git","-C",str(repo),"-c","core.hooksPath=/dev/null","add","--","review"],check=True)
        subprocess.run(["git","-C",str(repo),"-c","core.hooksPath=/dev/null","-c","user.name=Fixture",
                        "-c","user.email=fixture@example.invalid","-c","commit.gpgSign=false","commit","-qm",message],check=True)
    commit("Record review inputs")
    if args.online:
        for rid in ["GHSA-c2qf-rxjj-qqgw","ASVS-5.0.0-12.3.2"]:
            audit("research",scope,"--id",rid,"--online")
    before = audit("run",scope).splitlines()[0]
    app.write_text(app.read_text().replace("verify=False","verify=True"))
    ci.write_text(ci.read_text().replace("permissions: write-all","permissions:\n      contents: read"))
    write_lock("7.5.2")
    commit("Apply three defensive fixes")
    after = audit("run",scope).splitlines()[0]
    print(audit("verify",before,after,"--output-dir",root/"verified"))
    report = json.loads((root/"verified/report.json").read_text())
    assert len(report["findings"])==3 and all(f["verification"]["status"]=="passed" for f in report["findings"])
    print(root/"verified/report.md")

if __name__ == "__main__":
    main()
