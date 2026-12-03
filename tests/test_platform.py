import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from examples.make_demo import create
from scopeaudit import analysis, jobs, network, reports
from scopeaudit.scope import AuditError, Temporary, load_scope, read_local, discover


class Platform(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.scope = create(self.base / "demo")
        self.repo = self.scope.parent / "repository"
        self.state = self.base / "state"
        self.cfg = json.loads(self.scope.read_text())
        self.env = {**os.environ, "OPENAI_API_KEY": "isolated-env-secret-test", "PYTHONDONTWRITEBYTECODE": "1"}

    def change(self):
        self.scope.write_text(json.dumps(self.cfg))

    def cmd(self, *args):
        return [sys.executable, "-I", str(ROOT / "auditctl"), "--state", str(self.state), *map(str, args)]

    def cli(self, *args, ok=True):
        p = subprocess.run(self.cmd(*args), text=True, capture_output=True, timeout=120, env=self.env)
        self.assertEqual(p.returncode, 0 if ok else 2, p.stderr + p.stdout)
        return p.stdout.strip()

    def start(self):
        return self.cli("run", self.scope).splitlines()[0]

    def background(self):
        p = subprocess.Popen(self.cmd("run", self.scope), text=True, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=self.env)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.stdout.close)
        def clean():
            if p.poll() is None:
                p.kill()
                p.wait(timeout=8)
        self.addCleanup(clean)
        jid = p.stdout.readline().strip()
        self.assertRegex(jid, r"^[a-f0-9]{16}$")
        return p, jid

    def progress(self, jid):
        with sqlite3.connect(self.state / "jobs.sqlite") as db:
            return db.execute("SELECT count(result),count(*) FROM tasks WHERE job=?", (jid,)).fetchone()

    def wait_checkpoint(self, p, jid):
        end = time.monotonic() + 60
        while time.monotonic() < end:
            done, total = self.progress(jid)
            if 0 < done < total:
                return done
            self.assertIsNone(p.poll(), "Worker exited before interrupt test")
            time.sleep(.03)
        self.fail("No checkpoint within deadline")

    def slow_repo(self):
        for n in range(8):
            (self.repo / f"review/unit{n}.py").write_text(f"value = {n}\n")

    def test_reports_scope_redaction_and_comparison(self):
        (self.repo / "review/jump.py").symlink_to(self.repo / "excluded/private.py")
        (self.repo / "review/jumpdir").symlink_to(self.repo / "excluded", target_is_directory=True)
        os.link(self.repo / "excluded/private.py", self.repo / "review/alias.py")
        (self.repo / "review/binary.dat").write_bytes(b"not-a-source")
        jid = self.start()
        d = json.loads(self.cli("export", jid, "--format", "json"))
        self.assertEqual(d["files"], 7)
        self.assertEqual({f["rule"] for f in d["findings"]}, {"SECRET","B501","DOCKER-ROOT","CI-WRITE","COMPOSE-PRIV","API-HTTP","DEP-PIN"})
        b = next(f for f in d["findings"] if f["rule"] == "B501")
        self.assertEqual(b["line"], 4)
        self.assertEqual(set(b["tools"]), {"Bandit","Semgrep","SARIF/review/scan.sarif"})
        self.assertEqual({x["path"] for x in d["inventory"]["skipped"]}, {"review/jump.py","review/jumpdir","review/alias.py","review/binary.dat"})
        self.assertEqual(b["asvs"], ["v5.0.0-12.3.2"])
        self.assertTrue(all(f["model"] is None for f in d["findings"]))
        for fmt in ["json", "md", "sarif"]:
            expected = (self.state / "reports" / jid / ("report." + fmt)).read_text()
            self.assertEqual(expected.strip(), self.cli("export", jid, "--format", fmt))
        for p in self.state.rglob("*"):
            if p.is_file():
                data = p.read_bytes()
                for sentinel in (b"fixture-only-71FDs9K5", b"outside-fixture-sentinel", b"isolated-env-secret-test",
                                 b"raw-import-sentinel"):
                    self.assertNotIn(sentinel, data)
        (self.repo / "review/Dockerfile").write_text("FROM scratch\nUSER 1001\n")
        (self.repo / "review/other.py").write_text('password = "another-fake-fixture"\n')
        other = self.start()
        diff = json.loads(self.cli("compare", jid, other))
        self.assertEqual([f["rule"] for f in diff["new"]], ["SECRET"])
        self.assertEqual([f["rule"] for f in diff["resolved"]], ["DOCKER-ROOT"])

    def test_missing_expired_future_and_traversal(self):
        for auth, text in [({}, "Missing"), ({**self.cfg["authorization"], "until":"2000-01-01T00:00:00Z"}, "expired"),
                           ({**self.cfg["authorization"], "from":"2099-01-01T00:00:00Z"}, "not started")]:
            self.cfg["authorization"] = auth
            self.change()
            jid = self.cli("run", self.scope, ok=False).splitlines()[0]
            status = json.loads(self.cli("status", jid))
            self.assertIn(text, status["reason"])
            self.assertEqual(status["units"], 0)
            self.assertTrue(status["events"])
        scope = create(self.base / "another")
        cfg = json.loads(scope.read_text())
        cfg["repos"][0]["directories"] = ["../private"]
        scope.write_text(json.dumps(cfg))
        with self.assertRaises(AuditError):
            load_scope(scope)

    def test_refuses_link_replacement_after_discovery(self):
        repo = load_scope(self.scope)[0]["repos"][0]
        self.assertIn("review/app.py", discover(repo))
        p = self.repo / "review/app.py"
        p.unlink()
        p.symlink_to(self.repo / "excluded/private.py")
        with self.assertRaises(AuditError):
            read_local(repo, "review/app.py")

    def test_sigkill_resume_and_concurrent_lock(self):
        self.slow_repo()
        p, jid = self.background()
        before = self.wait_checkpoint(p, jid)
        # A second worker must fail even while the first is stopped by the OS.
        os.kill(p.pid, signal.SIGSTOP)
        self.cli("resume", jid, ok=False)
        p.kill()
        p.wait(timeout=10)
        self.assertGreaterEqual(self.progress(jid)[0], before)
        self.assertEqual(json.loads(self.cli("status", jid))["status"], "interrupted")
        self.cli("cycle", self.scope)
        st = json.loads(self.cli("status", jid))
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["checkpointed"], st["units"])
        self.assertEqual(len(json.loads(self.cli("status"))), 1)

    def test_operator_stop_and_resume(self):
        self.slow_repo()
        p, jid = self.background()
        self.wait_checkpoint(p, jid)
        self.cli("stop", jid)
        p.wait(timeout=15)
        self.assertEqual(json.loads(self.cli("status", jid))["status"], "paused")
        self.assertIn("paused", self.cli("cycle", self.scope))
        self.cli("resume", jid)
        self.assertEqual(json.loads(self.cli("status", jid))["status"], "completed")

    def test_revocation_during_execution(self):
        self.slow_repo()
        p, jid = self.background()
        self.wait_checkpoint(p, jid)
        self.scope.unlink()
        self.assertEqual(p.wait(timeout=12), 2)
        self.assertEqual(json.loads(self.cli("status", jid))["status"], "failed")

    def test_deadline_and_retry_budget(self):
        self.cfg["limits"].update(task_seconds=1, retries=1)
        db = jobs.database(self.state)
        self.addCleanup(db.close)
        self.change()
        jid = jobs.create(db, self.scope)
        with patch.object(jobs, "plan", side_effect=lambda *_: time.sleep(8)):
            with self.assertRaisesRegex(AuditError, "Retry budget exhausted"):
                jobs.run(db, self.state, jid)
        self.assertEqual(jobs.job(db, jid)["failures"], 2)

    def test_expiry_during_unit(self):
        self.cfg["authorization"]["until"] = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat()
        self.change()
        db = jobs.database(self.state)
        self.addCleanup(db.close)
        jid = jobs.create(db, self.scope)
        with patch.object(jobs, "plan", side_effect=lambda *_: time.sleep(8)):
            with self.assertRaisesRegex(AuditError, "expired"):
                jobs.run(db, self.state, jid)
        self.assertEqual(jobs.status(db, jid)["units"], 0)

    def test_provider_payloads_require_opt_in(self):
        f = analysis.finding("B501", "secret_path.py", 2, "Bandit")
        source = '# private comment\ncustom_identifier("hidden-literal", verify=False)\n'
        from scopeaudit import evidence, triage
        evidence.annotate([f],"demo",f["path"],"source",source,"fixture")
        f = reports.normalized([f])[0]
        plan = dict(f["verification_plan"],file="selected-file")
        eid = f["evidence"][0]["id"]
        claim = {"text":"ok", "evidence_refs":[eid]}
        data = {"finding_id":f["finding_id"],"assessment":claim,"suggested_fix":claim,
                "missing_context":[],"verification_plan":plan,"evidence_refs":[eid]}
        msg = json.dumps(data)
        replies = {"openai":{"choices":[{"message":{"content":msg}}]},
                   "anthropic":{"content":[{"type":"text","text":msg}]},
                   "gemini":{"candidates":[{"content":{"parts":[{"text":msg}]}}]},
                   "ollama":{"message":{"content":msg}}}
        with patch.dict(os.environ, {key:"mock-credential" for key in network.KEYS}):
            for name, reply in replies.items():
                for snippets in (False, True):
                    with patch.object(network, "request", return_value=reply) as mock:
                        cfg = {"name":name, "model":"test", "send_snippets":snippets}
                        out = network.explain(cfg, f, network.masked_snippet(source,2))
                        self.assertEqual(out["analysis"]["assessment"]["text"], "ok")
                        body = json.dumps(mock.call_args.args[2])
                        self.assertEqual("masked_python" in body, snippets)
                        for secret in ("secret_path","private comment","hidden-literal","custom_identifier","mock-credential"):
                            self.assertNotIn(secret, body)
            data["assessment"] = dict(claim,text="mock-credential")
            with patch.object(network,"request",return_value={"message":{"content":json.dumps(data)}}):
                out = network.explain({"name":"ollama","model":"test"}, f)
                self.assertEqual(out["analysis"]["assessment"]["text"],"[redacted]")
            data["assessment"]["evidence_refs"] = ["ev-foreign"]
            with self.assertRaisesRegex(AuditError,"foreign evidence"):
                triage.validate(data,f,plan,{eid})

    def test_github_blobs_checks_and_denial(self):
        data = b"x=1\n"
        oid = network.hashlib.sha1(b"blob 4\0" + data).hexdigest()
        commit, tree = "a"*40, "b"*40
        repo = {"github":"example/fixture", "commit":commit, "files":["a.py"]}
        replies = [{"sha":commit,"tree":{"sha":tree}}, {"sha":tree,"tree":[{"path":"a.py","sha":oid,"mode":"100644","size":4}]},
                   {"encoding":"base64","size":4,"content":network.base64.b64encode(data).decode()},
                   {"id":12,"head_sha":commit,"status":"completed","output":{"annotations_count":2}},
                   [{"path":"a.py","start_line":1},{"path":"other.py","start_line":2}]]
        with patch.object(network, "github", side_effect=replies):
            self.assertEqual(network.git_files(repo), {"a.py":oid})
            self.assertEqual(network.git_read(repo, oid), data)
            self.assertEqual(len(network.annotations(repo, 12)), 1)
        import urllib.error
        err = urllib.error.HTTPError("https://api.github.com", 403, "raw-secret-error", {}, None)
        with patch.dict(os.environ, {"GITHUB_TOKEN":"fake"}), patch("urllib.request.OpenerDirector.open", side_effect=err):
            with self.assertRaisesRegex(AuditError, "source owner") as caught:
                network.github(repo, "/check-runs/12")
            self.assertNotIn("raw-secret-error", str(caught.exception))

    def test_yaml_and_untrusted_requirements(self):
        with self.assertRaises(AuditError):
            analysis.config_scan("compose.yml", "x: &loop [*loop]")
        with patch("pip_audit._service.pypi.PyPIService.query") as query:
            rows, notes = analysis.dependencies("requirements.txt", "-r ../../x\n--index-url https://example.invalid\n", True)
            self.assertEqual(len(rows), 2)
            query.assert_not_called()

    def test_report_only_scope_and_locationless_result(self):
        repo = self.cfg["repos"][0]
        repo.update(sources=["reports"], reported_files=["review/app.py"])
        self.change()
        path = self.repo / "review/scan.sarif"
        doc = json.loads(path.read_text())
        doc["runs"][0]["results"].append({"ruleId": "DL3002", "message": {"text": "raw-import-sentinel"}})
        path.write_text(json.dumps(doc))
        (self.repo / "review/app.py").unlink()
        d = json.loads(self.cli("export", self.start(), "--format", "json"))
        self.assertEqual(d["files"], 1)
        self.assertEqual({f["path"] for f in d["findings"]}, {"review/app.py", "review/scan.sarif"})
        self.assertTrue(any(f["line"] is None for f in d["findings"]))
        self.assertNotIn("raw-import-sentinel", json.dumps(d))

    def test_changed_pending_input_refused(self):
        cfg = load_scope(self.scope)[0]
        tasks = jobs.plan(cfg, self.state)
        item = next(t for t in tasks if t.get("path") == "review/app.py")
        (self.repo / item["path"]).write_text("changed = True\n")
        with self.assertRaisesRegex(AuditError, "input changed"):
            jobs.analyze(cfg, item, set())

    def test_provider_failure_preserves_core_finding(self):
        self.cfg["provider"] = {"name":"openai","model":"test"}
        self.change()
        db = jobs.database(self.state)
        self.addCleanup(db.close)
        jid = jobs.create(db,self.scope)
        with patch.object(network,"request", side_effect=AuditError("Access denied.")), patch.dict(os.environ,{"OPENAI_API_KEY":"mock"}):
            jobs.run(db,self.state,jid)
        result = jobs.report_for(db,jid)
        self.assertTrue(result["findings"])
        self.assertTrue(all(f["model"] is None for f in result["findings"]))
        self.assertTrue(any("Access denied" in n for n in result["notes"]))


if __name__ == "__main__":
    unittest.main()

