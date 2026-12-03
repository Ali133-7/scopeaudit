# Authorized workflow engine

ScopeAudit 2.1 runs a fixed sequence over a precise, time-limited grant. The operator writes `workflow.target` and `workflow.stages` in the scope file. CLI `--target` must equal that value; it cannot widen the grant. Run `workflow-plan` first to inspect target, allowed ports, selected routes, request cost, stage order, skipped stages and input hashes. `workflow-run` saves one parent job and child jobs under `SCOPEAUDIT_STATE` (default `./audit-state`).

| Stage | Input | Output and next stage |
| --- | --- | --- |
| `service_scan` | One exact IPv4 and 1–64 TCP ports in `network` | Pinned Nmap TCP connect inventory. Only observed open ports permit a separately approved live web/API stage. |
| `service_research` | Completed service inventory with exact versioned CPEs | Public NVD candidate matches. Requires `online_research: true`; only CPE strings are queried. |
| `static` | Explicit `repos` and source categories | Existing Bandit, Semgrep, OSV-Scanner, secret, Docker and CI checks per scanner policy. |
| `api_test` | Explicit `dynamic` origin, accounts and cases | Approved bounded fixture cases and evidence. An observed closed origin port skips this stage. |
| `web_discover` | Exact `discovery.seed_paths` and `web_live` origin | Bounded seed GETs produce a hashed URL snapshot. Linked paths outside exact live approval are only candidates. An observed closed origin port skips this stage. |
| `web_check` | Exact `web_live` origin/paths and either `--urls` or completed `web_discover` | Bounded GET/header and inert reflection observations. An observed closed origin port skips this stage. |
| `web_import` | Approved `web` host/prefix and `--nuclei`/`--zap` result files | Scope-filtered evidence and links to completed API checks. It does not run those scanners. |

Stages always execute in the table's order, regardless of list order in the scope. Omitted stages and optional stages lacking input appear with reasons in the plan and report. A target hostname is supported for web/API stages; Nmap currently requires exact IPv4. Nmap's light version detection can send service-specific probes; inspect `service-plan` and [service limits](services.md) before enabling it. A service banner or CPE match is a candidate, not a proven vulnerability.

If `web_discover` is selected, the operator supplies exact seed paths rather than `--urls`; the subsequent web check takes only the generated approved snapshot. `workflow-plan` shows the discovery request cost and a web check ceiling because the linked route set is not known before the seed fetch. See [scoped link discovery](web-discovery.md).

The workflow validates the current grant and scope hash between stages, and hashes each supplied input. Restart with `audit resume JOB_ID` to reuse completed child jobs and input hashes. `audit stop JOB_ID` sets the parent stop flag and forwards it to a running child. An individual static, API or web check can repeat after interruption because its runner has its own checkpoint rules. A failed child or modified scope/input requires a fresh workflow. Stage work uses the existing task and job time limits; no automatic unbounded retries are added.

The report includes each child's job ID, the scanned/skipped inventory and reason, normalized findings, evidence IDs, public references, suggested fixes and optional model interpretation. `workflow_links` connects observations only when they share a declared route; it never merges them into a confirmed exploit. Static findings can use the existing local `verify` command after a fixed snapshot is supplied. Live findings require a separate approved rerun or manual validation. Models cannot choose tools, change state or execute commands.

Run a reproducible local demonstration on Ubuntu after installing the locked dependencies and Nmap:

```bash
python3 -B examples/run_workflow_demo.py ./workflow-demo
```

The demo starts a disposable loopback HTTP fixture, grants only its random TCP port and one route, scans a small local Python file, then exports `report.md`, `report.json` and `report.sarif`. It makes no requests to the out-of-scope URL in its input list. Review `plan.json` before using real grants. Do not put credentials in the scope file or result files; use the documented environment variable names.

The checked-in [example report](../example-results-workflow/report.md) shows one Bandit TLS finding, two web leads, three completed stages and one out-of-scope URL excluded. Its findings are from a deliberately weak local fixture, not a public target.
