"""Evidence identities and conservative structural anchors. No source text is persisted."""
import ast
import hashlib
import json
import re
from pathlib import Path
import yaml




def key(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def python_sites(source):
    root = ast.parse(source)
    parents = {c: n for n in ast.walk(root) for c in ast.iter_child_nodes(n)}
    sites = []
    for n in ast.walk(root):
        if not isinstance(n, ast.Call):
            continue
        chain, binding = [], []
        parent = parents.get(n)
        while parent:
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                chain.append(parent.name)
            if isinstance(parent, ast.Assign):
                binding.extend(ast.dump(t) for t in parent.targets)
            parent = parents.get(parent)
        # Certificate settings can change while the business call remains at the same site.
        structure = [ast.dump(n.func), [ast.dump(x) for x in n.args],
                     [ast.dump(x) for x in n.keywords if x.arg != "verify"]]
        sites.append((n, key("python-call", chain, binding, structure)))
    return root, sites


def yaml_sites(source):
    sites = []
    def walk(node, trail):
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                walk(v, trail + [k.value])
        elif isinstance(node, yaml.SequenceNode):
            for v in node.value:
                walk(v, trail + ["[]"])
        elif node is not None:
            sites.append((node.start_mark.line + 1, trail))
    walk(yaml.compose(source, Loader=yaml.BaseLoader), [])
    return sites


def anchor(f, source, typ, sites):
    if source is None or typ == "reports" or not f["path"]:
        return None
    line, rule = f["line"], f["rule"]
    if rule == "OSV-LOCK":
        return key("npm", f["locator"], f["advisory"])
    if rule == "DEP-ADVISORY":
        return key("dependency", f["detail"])
    if rule == "DOCKER-ROOT":
        return key("docker", "final-stage-user")
    if rule in {"CI-WRITE","CI-TLS","COMPOSE-PRIV","API-HTTP"}:
        paths = [p for n, p in sites if n == line]
        if len(paths) == 1:
            if rule == "CI-WRITE":
                f["permission_path"] = paths[0]
            return key("yaml", paths[0])
    if f["path"].endswith(".py"):
        calls = [(n,a) for n,a in sites if n.lineno <= (line or 0) <= n.end_lineno]
        if rule == "B501":
            calls = [(n,a) for n,a in calls if any(k.arg == "verify" for k in n.keywords)]
        if len(calls)>1 and f.get("column"):
            calls = [(n,a) for n,a in calls if n.lineno == line and n.col_offset+1 == f["column"]]
        if len(calls) == 1:
            return calls[0][1]
        if rule == "SECRET" and line:
            tree = ast.parse(source)
            assignments = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and n.lineno == line]
            if len(assignments) == 1:
                return key("assignment", [ast.dump(t) for t in assignments[0].targets])
    if rule == "JS-TLS" and line and f.get("column"):
        prefix = source.splitlines()[line-1][:f["column"]-1]
        binding = re.search(r"\b(?:let|const|var)\s+([A-Za-z_$][\w$]*)\s*=\s*$", prefix)
        if binding:
            return key("https-agent-binding", binding[1])
    return None


def annotate(rows, repo, path, typ, source, sha, state=None):
    from . import research
    sites = []
    if source and rows:
        if typ == "source" and path.endswith(".py"):
            _, sites = python_sites(source)
        elif typ in {"ci","docker","openapi"} and not Path(path).name.startswith("Dockerfile"):
            sites = yaml_sites(source)
    for f in rows:
        f["repo"] = repo
        f["anchor"] = anchor(f, source, typ, sites)
        obs = {"tool": f["tools"][0], "rule_id": f.get("tool_rule", f["rule"]), "file": f["path"],
               "line": f["line"], "column":f.get("column"), "source_file": path, "source_sha256": sha}
        if f.get("origin_tool"):
            obs["origin_tool"] = f["origin_tool"]
        if f.get("flows"):
            obs["flows"] = f["flows"]
        obs["id"] = "ev-" + key(repo, obs)[:32]
        f["evidence"] = [obs]
        refs = f.setdefault("references", [])
        requests = ["ASVS-" + c.removeprefix("v") for c in f["asvs"]]
        if f.get("advisory"):
            requests.append(f["advisory"])
        if f["rule"] == "DEP-ADVISORY":
            requests.append(f["detail"].rsplit("/",1)[-1])
        if f["rule"] == "CI-WRITE":
            refs.append({"id":"github.workflow.permissions", "source":"GitHub Actions workflow syntax",
                         "url":"https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions",
                         "retrieved":None, "affected":[], "fixed":[]})
        for rid in requests:
            saved = research.cached(state, rid)
            refs.extend(saved)
            if not saved and rid.startswith("ASVS-"):
                refs.append({"id": rid, "source": "ASVS mapping", "url": research.ASVS,
                             "retrieved": None, "affected": [], "fixed": []})


TEMPLATES = {
    "B501": ("python.requests.tls", "Server certificate validation", "Rescan and inspect the same Requests call in the fixed AST.",
             "A unique matching call uses certificate verification with a statically supported setting."),
    "CI-WRITE": ("github.job.permissions", "Least-privilege job token", "Parse effective job permissions and compare with the owner's exact map.",
                 "Every targeted job matches its declared permission map."),
    "OSV-LOCK": ("npm.lock.advisory", "Patched locked dependency", "Compare the locked version with the advisory ranges and rescan the same lockfile.",
                 "The same package instance is outside the affected ranges and the offline scanner confirms its version."),
    "API-ACCESS": ("api.case.rerun", "ASVS 5.0.0 8.2.2", "Rerun the approved two-account object access case after fixing the test service.",
                   "The owner reads the fixture and the other account receives the declared denial status."),
    "API-SQLI": ("api.case.rerun", "ASVS 5.0.0 1.2.4", "Rerun the approved fixture search case after parameterizing the query.",
                 "The baseline and both bounded probes preserve the same fixture visibility."),
    "API-STORED-XSS": ("api.case.rerun", "ASVS 5.0.0 1.2.1", "Rerun the approved write, view and cleanup case after fixing HTML output encoding.",
                       "The stored fixture is HTML encoded in the viewer response and cleanup succeeds."),
    "API-COOKIE-FLAGS": ("api.case.rerun", "Named session cookie policy",
                         "Rerun the exact approved GET case and inspect only the named cookie's attributes.",
                         "The same route issues the named cookie with Secure, HttpOnly and the declared SameSite value."),
    "WEB-MISSING-HEADERS": ("manual.web.review", "Declared response header policy",
                            "Confirm the header applies to this response, inspect its value, then rerun the approved web-check GET.",
                            "The applicable header has a correct value and the same route's header check passes."),
    "WEB-HTML-REFLECTION": ("manual.web.review", "ASVS 5.0.0 1.2.1",
                            "Inspect the browser output context and encoding, then rerun the approved inert web-check marker.",
                            "The same query name no longer reflects raw markup; an owner reviews browser safety."),
}


def verification_plan(f):
    t = TEMPLATES.get(f["rule"])
    if f["rule"].startswith("NVD-CVE-"):
        t = ("manual.service.review", "Verified vendor applicability",
             "Confirm the installed build, package backports and vendor advisory for this exact service.",
             "An owner documents the affected build and a fixed version, or records why this CVE does not apply.")
    if t is None:
        t = ("manual.review", f["asvs"][0] if f["asvs"] else f["rule"],
             "Inspect the cited source location and apply this rule's remediation: " + f["fix"],
             "An owner confirms the reviewed change and records a passing check against this file.")
    return dict(zip(("template_id","file","control","check","success_criterion"), [t[0], f["path"], *t[1:]]))
