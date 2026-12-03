import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scopeaudit import analysis,evidence,native,reports,research,verify
from scopeaudit.scope import AuditError
from examples.make_demo import create

def scan_python(source):
    path="client.py"
    rows=analysis.bandit(path,source)+native.semgrep(path,source)
    evidence.annotate(rows,"demo",path,"source",source,evidence.key(source))
    return reports.normalized(rows)

def report(rows):
    return {"job":"fixture","policy":"profile","findings":rows,"notes":[]}

class Release11(unittest.TestCase):
    def test_distinct_matching_calls_and_line_movement(self):
        def function(name, flag):
            return f"def {name}(url):\n    return requests.get(url, verify={flag})\n"
        before="import requests\n"+function("first",False)+function("second",False)
        after="import requests\n\n"+function("first",True)+function("second",False)
        a,b=scan_python(before),scan_python(after)
        diff=reports.compare(report(a),report(b))
        self.assertEqual(diff["unchanged"],1)
        self.assertEqual([f["line"] for f in diff["resolved"]],[3])
        self.assertEqual(verify.tls(a[0],after)[0],"passed")
        self.assertEqual(verify.tls(a[1],after)[0],"failed")

    def test_ambiguous_repeated_calls_require_review(self):
        line='requests.get(url, verify=False)\n'
        a=scan_python("import requests\n"+2*line)
        b=scan_python("import requests\n"+line)
        d=reports.compare(report(a),report(b))
        self.assertFalse(d["resolved"])
        self.assertTrue(d["needs_review"])
        self.assertEqual(verify.tls(a[0],"import requests\n"+line)[0],"needs_review")

    def test_semgrep_language_pairs(self):
        for ext in ("py","js","ts"):
            for bad in (True,False):
                with self.subTest(ext=ext,bad=bad):
                    source=("import requests\nrequests.get(url, verify="+str(not bad)+")" if ext=="py" else
                            "const agent = new https.Agent({rejectUnauthorized: "+str(not bad).lower()+"});")
                    rows=native.semgrep("file."+ext,source)
                    self.assertEqual(len(rows),int(bad))

    def test_ci_exact_job_policy(self):
        path=".github/workflows/ci.yml"
        f={"path":path,"permission_path":["jobs","build","permissions"]}
        repo={"ci_permissions":{path:{"build":{"contents":"read"}}}}
        for perms,expected in [("write-all","failed"),("{contents: write}","failed"),("{contents: read}","passed")]:
            source="jobs:\n  build:\n    permissions: "+perms+"\n"
            self.assertEqual(verify.permissions(f,source,repo)[0],expected)
        self.assertEqual(verify.permissions(f,source,{})[0],"needs_review")

    def test_osv_lock_pair_and_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"osv-scalibr/npm"
            db.mkdir(parents=True)
            with zipfile.ZipFile(db/"all.zip","w") as z:
                z.write(ROOT/"examples/semver-advisory.json","GHSA-c2qf-rxjj-qqgw.json")
            def lock(v):
                return json.dumps({"name":"fixture","version":"1.0.0","lockfileVersion":3,
                    "packages":{"":{"dependencies":{"semver":v}},"node_modules/semver":{"version":v}}})
            with patch.dict(os.environ,{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY":tmp}):
                path="package-lock.json"
                bad,_=native.osv(path,lock("7.5.1"))
                good,_=native.osv(path,lock("7.5.2"))
                self.assertEqual(len(bad),1)
                self.assertEqual(good,[])
                self.assertEqual(verify.dependency(bad[0],lock("7.5.1"))[0],"failed")
                self.assertEqual(verify.dependency(bad[0],lock("7.5.2"))[0],"passed")

    def test_model_cannot_clear_an_affected_lock(self):
        from scopeaudit.triage import review
        f={"rule":"OSV-LOCK","match_confidence":"structural","installed":"7.5.1","package":"semver",
           "advisory":"GHSA-c2qf-rxjj-qqgw","references":[{"fixed":["7.5.2"]}],"model":{"analysis":{
           "assessment":{"text":"Already patched."},"suggested_fix":{"text":"No action is required."},"missing_context":[]}}}
        self.assertEqual(review(f)[0],"needs_review")

    def test_flow_is_atomic_and_in_scope(self):
        def loc(p):
            return {"physicalLocation":{"artifactLocation":{"uri":p},"region":{"startLine":1}}}
        def flow(paths):
            return {"threadFlows":[{"locations":[{"location":loc(p)} for p in paths]}]}
        result={"ruleId":"B501","locations":[loc("a.py")],"codeFlows":[flow(["a.py","b.py"]),flow(["a.py","../x.py"])]}
        doc={"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Bandit"}},"results":[result]}]}
        rows,_=analysis.sarif("input.sarif",json.dumps(doc),{"a.py","b.py"})
        self.assertEqual([[p["file"] for p in seq] for seq in rows[0]["flows"]],[["a.py","b.py"]])

    def test_public_research_guards(self):
        with tempfile.TemporaryDirectory() as t:
            cfg=json.loads(create(Path(t)/"demo").read_text())
            with patch("scopeaudit.network.request") as http:
                for ident,online,pkg in [("GHSA-c2qf-rxjj-qqgw",False,None),("private.py",True,None),
                                         (None,True,["npm","private-package","1.2.3"])]:
                    with self.assertRaises(AuditError):
                        research.research(cfg,Path(t),ident,online,pkg)
                http.assert_not_called()

if __name__=="__main__":
    unittest.main()
