# ScopeAudit 2.3.2

Use `audit hunter-review scope.json --output-dir ./hunter-reports --watch` for a local evidence queue, retest history and editable disclosure drafts. [Review queue and ticket tracking](docs/hunter-review.md).

Use `web-crawl` for an inventory of exact approved pages. Use `web-import --header-har` to run the optional Nuclei header check on saved responses, or `--sqlmap` to review an existing summary CSV. Both evidence inputs also work with the workflow's `web_import` stage. [Commands and input formats](docs/web-discovery.md#coverage-inventory-and-offline-evidence).

A Linux CLI for authorized security reviews of source trees, exact Python dependencies, deployment configuration and existing scan evidence. The separate `api-test` command performs bounded checks against an approved test service. A run produces a ranked Markdown report, machine-readable JSON and SARIF 2.1.0. The default static profile works offline after installation.

[الدليل العربي](README.ar.md) · [Evidence-led methodology](docs/methodology.md) · [Scoped link discovery](docs/web-discovery.md) · [Workflow engine](docs/workflow.md) · [TCP service inventory](docs/services.md) · [Live web review](docs/web-live.md) · [Autonomous review guide](docs/autonomous.md) · [Tool selection and ASVS mappings](docs/tools.md) · [Verification](docs/verification.md) · [Changes](CHANGELOG.md)

The [2026-12-04 authorized `testphp.vulnweb.com` VPS trial](example-results-vulnweb-20261204/RESULTS.md) records the actual scope, two filtered TCP ports, an offline URL plan and JSON/Markdown/SARIF exports. The target did not respond from the VPS, so this trial established no live vulnerability finding.

Use `audit target-check ./scope.json --output ./connectivity.json` to compare one approved host's current DNS A records with its exact IPv4 network target and make at most two bounded TCP attempts per approved port. A mismatch sends no TCP traffic. Timeouts, refusals and open connections are recorded as connectivity evidence, never vulnerability findings. Temporary web connection errors now pause the job for manual review and `audit resume JOB_ID`; protection responses still stop without retry. For a publicly authorized, credential-free HTTP test site, `web_live.allow_http: true` explicitly permits port 80. Bearer tokens are forbidden in that mode. [Connection example](example-results-vulnweb-20261204/connection-scope.json) · [Live web limits](docs/web-live.md).

## Quick start on Ubuntu 24.04

```bash
sudo apt-get update
sudo apt-get install -y python3.12-venv git
git clone https://github.com/Ali133-7/scopeaudit.git
cd scopeaudit
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/python -m pip check
python3 deploy/install_tools.py
python3 deploy/install_nmap.py
audit() { .venv/bin/python -I ./auditctl --state "$PWD/audit-state" "$@"; }
.venv/bin/python -B examples/run_hunt_demo.py ./hunt-demo
```

The demo uses only a disposable loopback service. Its [plan](example-results-hunt/plan.json), [weak report](example-results-hunt/before.md) and [comparison](example-results-hunt/comparison.json) show three stages, three resolved leads and a linked route withheld from live testing. For your own review, create a private copy of [the hunt scope template](examples/hunt-scope.json), replace its expired grant and exact target, then run `audit validate`, `audit workflow-plan`, and `audit workflow-run`. Read [authorization and stage limits](docs/workflow.md) before using a live target. Keep real credentials outside the scope file.

## Methodology coverage and named session-cookie checks (2.3)

The offline `api-risk-map` command maps an approved local OpenAPI inventory and declared cases to all ten OWASP API Top 10 (2023) risks and eleven stable WSTG v4.2 testing domains. It reports `unassessed`, `manual_required`, `planned`, `lead`, `inconclusive` or `sample_passed`, with evidence IDs and concrete review steps. The unified `api_auto` report includes the map in Markdown, JSON and SARIF. A passing sample covers only its declared route, role, parameter and state; no risk category is certified secure.

An optional `cookie_flags` case checks one explicitly named session cookie on an exact approved GET route for `Secure`, `HttpOnly` and the operator's required `SameSite` value. It makes one request, never stores the cookie value, and marks an absent cookie `needs_review`. The expanded manual catalog covers property and function authorization, injection variants, cache and cookie behavior. Browser, business-logic, race, SSRF and other contextual reviews remain explicit human work. The [methodology guide](docs/methodology.md) records official sources and the review sequence.

```bash
audit api-risk-map ./scope.json --repo fixture-api --file openapi.yaml --format md > risk-map.md
audit workflow-run ./scope.json
audit api-risk-map ./scope.json --repo fixture-api --file openapi.yaml \
  --job API_CHILD_ID --format json > risk-map-with-evidence.json
```

[Example methodology map](example-results-api-workflow/risk-map.md) · [Unified report](example-results-api-workflow/before.md).

## OpenAPI review in the unified workflow (2.2)

Add `api_auto` to `workflow.stages` to run the existing deterministic OpenAPI review after an optional approved Nmap service scan. The plan shows the document hash, selected exact GET paths, explicit fixture cases, skipped operations and total request cost. A closed observed port skips API traffic. The unified report retains child job IDs, evidence, skipped reasons, model interpretation if enabled, and Markdown/JSON/SARIF exports. Use `api_auto` or `api_test` in one workflow; they cannot both run because that would duplicate requests. OpenAPI does not authorize new live paths. SQL, XSS and access-control checks run only for the disposable cases already listed in `dynamic.cases`.

```bash
cp examples/api-workflow-scope.json ./my-api-workflow.json
# Replace the expired grant, approved OpenAPI root, exact target/port and fixture cases.
export SCOPEAUDIT_OWNER_TOKEN='disposable-owner-token'
export SCOPEAUDIT_PEER_TOKEN='disposable-peer-token'
audit validate ./my-api-workflow.json
audit workflow-plan ./my-api-workflow.json
audit workflow-run ./my-api-workflow.json
audit export JOB_ID --format md --output ./review.md
audit export JOB_ID --format json --output ./review.json
audit export JOB_ID --format sarif --output ./review.sarif
```

The [loopback acceptance run](examples/run_api_workflow_demo.py) uses a disposable service and before/after fixture. Its [weak report](example-results-api-workflow/before.md), [fixed report](example-results-api-workflow/after.md), [plan](example-results-api-workflow/plan.json) and [comparison](example-results-api-workflow/comparison.json) show seven leads resolved by the same approved checks. These findings are test fixtures, not public target findings. See the [workflow policy](docs/workflow.md) and [autonomous review limits](docs/autonomous.md).

## Scoped link discovery in 2.1

The new `web_discover` workflow stage makes one bounded GET request per **exact, approved seed path**. It extracts link paths and query parameter names from HTML, discards query values and response bodies, and writes a hashed URL snapshot. `web_check` consumes only routes that also appear in the exact `web_live.paths` allowlist. Links outside the host/prefix and routes needing exact path approval are counted in the report but never visited. The planner shows the seed request cost and a ceiling for the later checks; the final report shows actual requests and skipped reasons. No subdomain guessing, general crawling, login automation, SQL exploitation or WAF bypass is performed. [Design and limits](docs/web-discovery.md).

```bash
cp examples/hunt-scope.json ./my-hunt.json  # replace the expired example grant
audit validate ./my-hunt.json
audit workflow-plan ./my-hunt.json
audit workflow-run ./my-hunt.json
audit status JOB_ID
audit export JOB_ID --format md --output ./hunt-report.md
```

You can run `web-discover-plan` and `web-discover` separately. A complete demonstration of Nmap → link discovery → scoped web review is `.venv/bin/python -B examples/run_hunt_demo.py ./hunt-demo`. Existing source and API checks can be added as separate approved workflow stages.

## Authorized workflow in 2.0

`workflow-plan` accepts one exact target from the time-limited scope, an optional approved URL list and optional operator-supplied Nuclei/ZAP results. It prints the fixed stage order, exact Nmap ports, request cost and input hashes before traffic. `workflow-run` executes only the stages named in the scope: bounded TCP service inventory, opt-in public CPE research, static repository review, approved API fixture tests, read-only web checks, and import of existing external observations. Nmap findings feed public CPE research; a closed TCP port skips a separately approved web/API stage; API evidence is passed to the result importer. A unified report retains child job IDs and links observations on the same approved route without claiming they prove the same issue. No tool or model may add targets, paths, commands or stages at runtime.

```bash
cp examples/workflow-scope.json ./my-workflow.json
# Edit the grant, exact target, port allowlist, optional repository and web paths.
audit validate ./my-workflow.json
audit workflow-plan ./my-workflow.json --target 127.0.0.1 --urls ./approved-urls.txt
audit workflow-run ./my-workflow.json --target 127.0.0.1 --urls ./approved-urls.txt
audit status JOB_ID
audit stop JOB_ID
audit resume JOB_ID
audit export JOB_ID --format md --output ./review.md
audit export JOB_ID --format json --output ./review.json
audit export JOB_ID --format sarif --output ./review.sarif
```

The example scope contains an expired placeholder grant and must be edited. Domains can be exact web/API targets; the Nmap stage requires an exact IPv4 address. Online NVD research is disabled unless both `service_research` and `online_research: true` are declared. External Nuclei/ZAP results are imported as data, never launched. The sample loopback run is `.venv/bin/python -B examples/run_workflow_demo.py ./workflow-demo`. [Example plan](example-results-workflow/plan.json) · [Markdown report](example-results-workflow/report.md) · [JSON report](example-results-workflow/report.json) · [SARIF report](example-results-workflow/report.sarif) · [Policy, stage handoff and limits](docs/workflow.md).

## Exact TCP service inventory in 1.9

`service-plan` shows the precise IPv4 targets, TCP ports and methods before traffic. `service-scan` runs a pinned, separately installed Nmap with unprivileged TCP connect scanning; optional light version detection runs only on ports observed open. It exports service state, detected product/version/CPE, evidence IDs, skipped records, and suggested next checks in Markdown, JSON and SARIF. Web review is suggested only when appropriate and is never launched from a port result. `service-import` accepts existing Nmap XML under the same exact scope. `service-research --online` is a separate opt-in NVD lookup for at most four public versioned CPEs. CVE matches are low-confidence candidates requiring vendor and build verification; they are not confirmed vulnerabilities. No target IP or private data is sent to NVD. Nmap is not bundled with the Apache-2.0 release; it has its own NPSL terms.

```bash
# Copy examples/service-scope.json and set the actual grant, IPs and ports.
python3 -B deploy/install_nmap.py  # optional pinned user-local Ubuntu tool set
audit validate ./service-scope.json
audit service-plan ./service-scope.json
audit service-scan ./service-scope.json
audit status SERVICE_JOB_ID
audit export SERVICE_JOB_ID --format md --output ./services.md
audit service-research SERVICE_JOB_ID --online
audit export RESEARCH_JOB_ID --format sarif --output ./candidates.sarif
```

Only exact IPv4 addresses and declared TCP ports are accepted; no CIDR, wildcards, OS guessing or user-selected NSE scripts. Nmap's version detection may invoke version-category scripts and send multiple probes. Rate and timeout limits apply, but a packet cap does not guarantee a strict version-probe count. [Methodology, license and operating guide](docs/services.md). Run `python3 -B examples/run_service_demo.py ./my-service-demo` on Ubuntu for a real loopback scan plus a **separately labeled synthetic XML import**. [Live report](example-results-services/live.md) · [Synthetic import](example-results-services/synthetic-import.md) · [NVD candidates from the synthetic input](example-results-services/research.md).

## Read-only web leads in 1.8

`web-check-plan` turns an operator-supplied URL list into an exact, bounded plan without sending traffic. `web-check` then makes GET requests only to the approved `web_live.origin` and exact `web_live.paths`. It checks the presence of declared security headers and tests at most two nonsensitive query names per route with inert HTML markup. Raw markup in an HTML response is an **injection lead**, not a confirmed XSS vulnerability. Query values from the input list are never replayed. Requests use an environment-only bearer token if configured, a maximum of 50 requests, at least 500 ms between requests, no redirects or environment proxy, and a 64 KiB response limit. A rate limit, unexpected denial, redirect, service error or recognized challenge stops without retry. These checks do not discover SQL injection, access-control flaws or business-logic vulnerabilities on arbitrary routes.

```bash
# Copy and edit the example scope; use a genuine, time-limited authorization.
export SCOPEAUDIT_OWNER_TOKEN='your-disposable-test-account-token'
audit validate ./web-live-scope.json
audit web-check-plan ./web-live-scope.json --urls ./approved-urls.txt
audit web-check ./web-live-scope.json --urls ./approved-urls.txt
audit status JOB_ID
audit export JOB_ID --format md --output ./web-review.md
audit export JOB_ID --format json --output ./web-review.json
audit export JOB_ID --format sarif --output ./web-review.sarif
audit resume JOB_ID  # only for an interrupted or paused job, after reviewing its cause
```

The [live web guide](docs/web-live.md) documents the exact scope fields, status meanings and troubleshooting. Run `python3 -B examples/run_web_check_demo.py ./my-web-demo` on Ubuntu to create a weak and fixed loopback service run, three export formats and a comparison. Its `scope.json`, `urls.txt` and `state/` are private working inputs; publish only redacted reports after review. [Example weak report](example-results-web-live/before.md) · [fixed report](example-results-web-live/after.md) · [comparison](example-results-web-live/comparison.json).

## Authorized autonomous assistant in 1.7

`auto-plan` reads an approved local OpenAPI file and selects only concrete GET routes named in the time-limited `autonomous.paths` allowlist. `auto-audit` runs one bounded header check per selected route and, when `include_approved_cases` is true, the explicitly declared API fixture cases. `--with-static` first reviews the approved repository inputs and returns separate static and API job IDs. The application selects and runs checks; an optional model interprets evidence-linked findings without controlling tools or case status. Findings, skipped operations and reasons, request counts, model notes and evidence are exported in Markdown, JSON and SARIF.

The runner uses exact origin and paths, environment-only test credentials, a request cap, at least 200 ms between requests, no redirects or environment proxy, and a 64 KiB response limit. A 429, unexpected 403, redirect, service error, invalid authenticated session or recognizable challenge stops the audit without retry; protection stops leave the job paused for an operator decision. It does not rotate identities, evade a WAF, crawl arbitrary links or infer that an untested route is secure. OpenAPI describes routes but does not grant live permission. [Policy and operating guide](docs/autonomous.md).

```bash
# Copy examples/auto-scope.json, then set a genuine approval reference and window.
audit validate ./auto-scope.json
audit auto-plan ./auto-scope.json
audit auto-audit ./auto-scope.json --with-static
audit status API_JOB_ID
audit export API_JOB_ID --format md --output ./auto-review.md
```

`python3 examples/run_auto_demo.py ./new-auto-demo` exercises static and API jobs on a loopback fixture, then reruns after a simulated fix. [Plan](example-results-auto-17/plan.json) · [Weak API report](example-results-auto-17/before-api.md) · [Fixed API report](example-results-auto-17/after-api.md) · [Comparison](example-results-auto-17/comparison.json).

The separate explicit API fixture suite still covers the declared access, SQL indicator and HTML cases: [1.7 before](example-results-api-17/before.md) · [after](example-results-api-17/after.md) · [coverage](example-results-api-17/coverage-after.json). These checks are included in an autonomous run only when declared in `dynamic.cases` and `include_approved_cases` is enabled.

For scheduled VPS operation, install the optional `scopeaudit-auto.timer` only after configuring a real grant. Its `auto-cycle` command resumes interruptions and leaves protection-paused jobs untouched on later ticks. [Systemd setup](docs/autonomous.md#optional-vps-schedule).

## What 1.6 covers

The built-in API runner checks only named, approved test fixtures. Its bounded cases are owner/peer object access, anonymous object access, Boolean SQL indicators on a declared query or JSON field, stored HTML script output with cleanup, inert HTML reflection, and presence of selected response security headers. `audit test-catalog` lists the exact request cost and manual review categories. An `api-coverage` status of `manual_required` identifies an application-specific review such as CSRF, DOM XSS, SSRF, upload, business logic, race conditions or resource limits; it sends no request and has no tool evidence. Header presence does not validate header values or prove browser protection. These outcomes must be reviewed against the application design. See [the case and coverage guide](docs/dynamic-coverage.md).

```bash
audit test-catalog
python3 examples/run_api_demo.py ./new-api-demo
```

[1.6 weak fixture](example-results-api-16/before.md) · [fixed fixture](example-results-api-16/after.md) · [operation coverage](example-results-api-16/coverage-after.json) · [comparison](example-results-api-16/comparison.json).

## Bounded live API testing in 1.5

`api-test` now covers approved two-account object access, Boolean SQL indicators in a query parameter or JSON body, stored HTML script output on a disposable note, and **inert** reflected HTML markup. The reflected marker cannot execute JavaScript; raw markup is reported as an HTML-injection lead, not proof of XSS. Every case names an exact path, account and parameter; the application enforces the scope window, HTTPS (except loopback), no redirects or environment proxies, a response-size limit and a total request budget. It never launches a general-purpose scanner against an arbitrary host.

`api-coverage` compares those cases with an authorized local OpenAPI file. It shows every documented method/path as `uncovered`, `planned`, `tested`, `partially_tested`, `needs_review` or `manual_required`. With `--job`, it attaches only completed checks from the **same scope version and test policy**, including real evidence IDs. A `tested` operation means a fixture check ran, not that the operation is secure. The OpenAPI document never expands the live authorization.

```bash
# Copy examples/api-scope.json, then set a genuine approval reference and active time window.
audit validate ./examples/api-scope.json
audit api-coverage ./examples/api-scope.json --repo fixture-api --file openapi.yaml
audit api-test ./examples/api-scope.json
audit api-coverage ./examples/api-scope.json --repo fixture-api --file openapi.yaml --job JOB_ID
audit export JOB_ID --format md --output ./api-review.md
```

The bundled fixture is loopback-only. For an external program, use accounts and objects you own and configure the precise approved origin and paths. Browser-confirmed reflected/DOM XSS, blind SQL injection, SSRF, file uploads, business logic and broader authorization matrices still require endpoint-specific checks and human review; no scanner can certify every vulnerability class from one URL list. [Detailed case and coverage guide](docs/dynamic-coverage.md).

Run `python3 examples/run_api_demo.py ./new-api-demo` to generate a complete weak/fixed loopback example. [Before](example-results-api-15/before.md) · [After](example-results-api-15/after.md) · [Coverage](example-results-api-15/coverage-after.json) · [Comparison](example-results-api-15/comparison.json).

## Multi-stage web leads in 1.3

The offline `web-plan` command coordinates operator-supplied URL lists from tools such as `waybackurls` with ScopeAudit's explicit API fixture checks. Add a `web` policy of exact hosts, approved path prefixes and a maximum line count, then run `audit web-plan ./web-scope.json --urls ./examples/archived-urls.txt --source waybackurls > web-plan.json`. The output strips query values, rejects out-of-scope routes and records candidate stages. It never visits the URLs. `kxss` reflection output is only a lead; optional Katana crawling, Nuclei templates, sqlmap and ZAP need their own scope and request budget before live use. [Methodology and tool status](docs/web-methodology.md) · [Example plan](example-results-web/plan.json)

## Correlate external scanner results in 1.4

With a current `web` scope, import operator-supplied Nuclei JSONL and/or ZAP Traditional JSON. Both formats may contain credentials, requests, responses and test payloads; keep originals in private storage. ScopeAudit reads at most 1 MiB per file, accepts only exact approved hosts and paths, and retains rule ID, severity, confidence, route, optional parameter and source SHA-256. Matching observations are correlated without merging away separate tool evidence. The resulting job exports Markdown, JSON and SARIF. A completed API child job can be attached using `--api-job` only when its scope and test policy match. Links require the same scheme, host, port, issue class, route and relevant parameter; a correlation remains `needs_review`.

```bash
audit web-import ./web-scope.json --nuclei ./examples/nuclei-results.jsonl --zap ./examples/zap-results.json
audit export IMPORT_JOB --format md
audit export IMPORT_JOB --format sarif --output ./web-review.sarif
```

The imported alerts remain `needs_review`: the report does not infer that a scanner match is an exploitable vulnerability. This command imports outputs; it does not launch Nuclei, ZAP or sqlmap against a target. [Import details](docs/web-methodology.md) · [Example report](example-results-web/imported.md)

## Authorized fixture API tests in 1.2

`api-test` runs bounded checks against an explicitly approved test origin: two-account object access, Boolean SQL indicators on named query or JSON fixtures, stored HTML script output with cleanup, and inert HTML reflection. Copy [the API scope example](examples/api-scope.json), set a real approval reference and time window, choose only test endpoints and accounts you control, and supply bearer tokens through the named environment variables. The example values are placeholders. HTTPS is required except for local loopback. Redirects and environment proxies are disabled. The command never executes JavaScript or database commands; it compares HTTP responses from the declared fixtures.

```bash
export SCOPEAUDIT_OWNER_TOKEN='test-account-token'
export SCOPEAUDIT_PEER_TOKEN='second-test-account-token'
audit validate ./api-scope.json
audit api-test ./api-scope.json
audit status JOB_ID
audit export JOB_ID --format md --output ./api-review.md
audit export JOB_ID --format json --output ./api-review.json
audit export JOB_ID --format sarif --output ./api-review.sarif
# Apply a fix on the test service, then rerun with the same scope and compare.
audit api-test ./api-scope.json
audit compare BEFORE_JOB AFTER_JOB
```

Each check stores an evidence ID and response status or Boolean observation, without response bodies or bearer tokens. A failed check produces a finding with a proposed fix. A passed rerun can resolve it in `compare`; inconclusive responses remain `needs_review`. The authorization is rechecked during execution, and the entire run is capped at `max_requests` (1–200). A stopped or interrupted job can be resumed with `audit resume JOB_ID`; that repeats its API cases. Configure fixtures so repeating a case is safe, and inspect a test service for a note left behind if interruption occurs between creation and cleanup. A finding from these probes is a narrow signal at the declared fixture, not a complete penetration test. No external target is used by the bundled tests.

[Example API findings](example-results-api/before.md) · [Passing rerun](example-results-api/after.md) · [Comparison](example-results-api/comparison.json)

Use `audit tool-plan ./api-scope.json` to list the built-in and optional tools for all approved cases, or `audit tool-plan ./api-scope.json --case search_fixture` for one case. The plan maps SQL injection to a constrained, separately approved sqlmap review and object access or stored XSS to ZAP manual review. It never runs either external tool or exposes account tokens. [Per-case usage and licenses](docs/tools.md#optional-tools-for-api-cases)

To exercise the HTTP transport on an Ubuntu host, run `python3 examples/api_fixture.py` in one terminal. Copy `examples/api-scope.json` to a private working file and set its approval reference and valid time window. In another terminal set `SCOPEAUDIT_OWNER_TOKEN=owner-demo-token` and `SCOPEAUDIT_PEER_TOKEN=peer-demo-token`, then run `audit validate ./api-scope.json` and `audit api-test ./api-scope.json`. Stop the fixture server, restart it with `python3 examples/api_fixture.py --fixed`, rerun `api-test`, and compare the two job IDs. The fixture binds only `127.0.0.1:8080` and uses disposable demonstration tokens. Keep real tokens in an environment or secret store.

## Install and try the local fixture

Use Ubuntu 24.04 LTS, x86-64 and its maintained CPython 3.12 package. The release lock pins the 33 Python distributions, including pip, to versions and SHA-256 wheel hashes selected on this platform. From the extracted project directory run:

```bash
sudo apt-get update
sudo apt-get install -y python3.12-venv git
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/python -m pip check
python3 deploy/install_tools.py
audit() { .venv/bin/python -I ./auditctl --state "$PWD/audit-state" "$@"; }
python3 examples/make_demo.py ./demo
audit validate ./demo/scope.json
audit run ./demo/scope.json
audit status
```

The fixture generator requires a new directory. It commits artificial source files and an excluded sibling tree to a fresh local Git repository, then writes a 24-hour grant limited to the fixture. The first line of `run` is the job ID. Run from a second terminal to inspect or stop an active foreground job, using the same interpreter and state directory. Reports appear in `audit-state/reports/JOB/`.

```bash
JOB=replace_with_printed_id
audit status "$JOB"
audit export "$JOB" --format md
audit export "$JOB" --format sarif --output ./review.sarif
audit export "$JOB" --format json --output ./review.json
audit stop "$JOB"       # active job
audit resume "$JOB"     # paused or interrupted job
audit compare "$JOB" SECOND_COMPLETED_JOB
```

## Evidence, research and fix verification in 1.1

The default native scanner list is `["semgrep","osv-scanner"]`. The installer verifies both pinned downloads. OSV-Scanner reads an operator-maintained local npm database. Place the official npm `all.zip` at `/var/lib/scopeaudit-osv/osv-scalibr/npm/all.zip`, or set `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` to the directory containing `osv-scalibr`. Refresh the database separately. The demo creates its own one-advisory database for reproducibility. [Offline database instructions](https://google.github.io/osv-scanner/usage/offline-mode/)

```bash
.venv/bin/python examples/verify_demo.py ./acceptance --online
# Include local model assessment with --ollama qwen2.5-coder:7b
audit research ./demo/scope.json --id GHSA-c2qf-rxjj-qqgw --online
audit research ./demo/scope.json --id ASVS-5.0.0-12.3.2 --online
audit research ./demo/scope.json --package npm semver 7.5.1 --online
audit verify BEFORE_JOB FIXED_JOB --output-dir ./verified
```

For package research, add `"public_packages":["npm/semver"]` to the trusted scope first. Omit `--online` to read cached records. Run research before the audit that should include those references. The report carries scoped file inventories, skip reasons, per-tool evidence IDs, eligible SARIF flow locations, public sources, retrieval dates and documented fix versions. Static documentation links are identified separately by a null retrieval date.

Set `provider.name` and `provider.model` as described below. Optional `timeout_seconds` accepts 1–300 seconds. Model output contains the finding ID, evidence IDs, assessment, missing context, suggested fix and the controller-approved verification plan. Foreign evidence IDs or a changed plan invalidate the response. The application retains human review for incomplete evidence.

For job permissions, declare the required map in the repository, for example `"ci_permissions":{".github/workflows/test.yml":{"build":{"contents":"read"}}}`. Run an audit before and after editing the authorized checkout. Verification reopens only matching fixed local files, checks their SHA-256 against the completed job, and reruns the static template. The outcomes are `passed`, `failed` and `needs_review`. Unsupported checks include a manual review step. The checks establish behavior at the reviewed site within the template's supported syntax. [Example verified report](example-results/report.md)

## Authorize the inputs

Copy `examples/local-scope.json` or `examples/github-scope.json`. Supply the actual approval reference, start and expiry with explicit UTC offsets, and only the repositories, source categories and paths covered by that approval. The examples ship with an empty reference. The grant file is a trusted operator document. Keep it outside writable review trees and give the service account read access. Obtain the referenced approval from the repository owner. The program validates the declared scope and time window locally.

A repository has a unique `id`. A local `root` may be absolute or relative to the scope file. Each entry in `directories` grants recursive access to that subdirectory. Use `"."` only for a whole-repository grant. The state directory must be separate from the approved input directories. Changes to the scope file, its removal or expiry stop an active review. The job event log records the reason. A revised grant starts a new job.

| Source category | Inputs and implemented review |
|---|---|
| `source` | Python AST checks with Bandit and bundled Semgrep rules for Python, JavaScript and TypeScript. Text source in Python, JavaScript/TypeScript, Go, Rust, Java, C/C++, C#, Ruby, PHP, Kotlin, Swift and shell also receives credential checks. |
| `dependencies` | `requirements*.txt`. Offline OSV-Scanner checks npm package-lock v2/v3. Exact `name==version` pins can receive a live PyPI advisory lookup. Other entries generate a review finding. Provide a fully resolved list to cover transitive dependencies. |
| `docker` | Final-stage explicit root `USER` in Dockerfile/Dockerfile.* and privileged services in standard compose YAML filenames. |
| `ci` | GitHub workflows with workflow/job `permissions: write-all` and GitLab CI variables disabling Git TLS verification. |
| `openapi` | `openapi` or `swagger` files with JSON/YAML extensions. Checks HTTP in top-level servers or schemes. |
| `reports` | SARIF 2.1.0 files listed by exact relative path in `reports`, and explicitly selected GitHub check-run annotations. |

Local discovery skips symbolic links, multiply-linked files, VCS metadata, vendor and common virtual environment/build dependency directories. Reads use directory descriptors and no-follow opens. Inputs are UTF-8, at most 1 MiB each and up to 5,000 units per job. YAML aliases and ambiguous mappings require manual review. Dockerfile checks cover ordinary single-line instructions. Container execution, code imports from reviewed repositories and dependency installation are outside the scan workflow.

For report-only review, use `sources: ["reports"]`, list the SARIF inputs in `reports`, and list the exact authorized source paths in `reported_files`. The latter can identify files absent from the host. SARIF locations must be repository-relative URIs under the authorized directories. The importer also accepts locations matching files in the job inventory. It counts results with ineligible paths in coverage notes. A result with no location points back to the supplied report. Known rules use local descriptions. Public advisory IDs and selected configuration rule IDs are retained. Other rule IDs use a hash. Raw import messages and evidence snippets are discarded.

Setting `"pypi": true` approves sending exact package names and versions to the PyPI advisory service. The scanner passes parsed pairs to pip-audit. Requirement directives, arbitrary URLs and source builds never enter a resolver. With the default `false`, the report records the absence of an advisory lookup wherever exact pins occur.

### GitHub code and CI

Use the GitHub example with an exact `owner/repo`, a 40-character commit SHA, approved relative `files` and optionally numeric `check_runs`. Enable the `reports` source for checks. Give a fine-grained repository token **Contents: read** for source and **Checks: read** for check annotations. Supply it as `GITHUB_TOKEN`. The connector uses GET on the fixed GitHub REST origin, resolves only approved paths through Git trees, rejects symlinks/submodules and verifies blob hashes. Tree lookup receives names in the containing directory. Only selected blob contents are retrieved. Check runs must be complete and match the pinned commit. Annotation paths are filtered to the grant. A 401, 403 or inaccessible resource records an owner-action message. [GitHub Git trees](https://docs.github.com/en/rest/git/trees) · [Git blobs](https://docs.github.com/en/rest/git/blobs) · [Check runs and annotations](https://docs.github.com/en/rest/checks/runs)

## Optional model interpretation

Set the `provider` object in the scope. Choose a model identifier available to your account or installed in Ollama. Example for a local model:

```json
{"name": "ollama", "model": "qwen2.5:7b", "send_snippets": false}
```

| Name | Credential or endpoint |
|---|---|
| `none` | Default. All core scanners run. |
| `openai` | `OPENAI_API_KEY`, Chat Completions |
| `anthropic` | `ANTHROPIC_API_KEY`, Messages |
| `gemini` | `GEMINI_API_KEY`, generateContent |
| `ollama` | Loopback `127.0.0.1:11434/api/chat`, locally installed model |

Inject credentials from the environment or a secret manager into the service process. Keep values out of scope JSON and arguments. Selecting a provider sends the rule, normalized reason, severity, confidence and fix. Dependency findings can include the package and advisory ID. The default omits filenames and source text. Explicit `send_snippets: true` additionally permits a three-line Python token excerpt around a direct finding. Only keywords and operators survive masking. Identifiers and literals become placeholders, comments are dropped, and credential findings never carry excerpts. Each provider returns validated JSON into the separate `model` field. Provider HTTP errors are recorded as coverage notes and the scanner observations remain available. Model analysis runs after the scanner checkpoints with a separate bounded request time. The dispatcher accepts only the four registered adapters and offers the model no execution tools. Add an adapter in `scopeaudit/network.py`, register its name in the configuration validator, and add a transport fixture test.

## Reading and comparing reports

Each finding gives the repository, relative path, available line, matching tools, reason, severity, confidence, remediation, related ASVS controls where applicable, and a separate optional model interpretation. Results are ordered first by severity and then by confidence. Bandit supplies its own severity/confidence. Other adapters use the documented rule defaults. An advisory match is high confidence, with medium triage severity pending application-specific impact assessment. Review coverage notes before drawing conclusions from an empty report.

Within a run, equivalent rule, detail, repository, file and line merge into one finding with multiple tool names. Across runs the matcher uses the rule, repository-relative file and structural site, including Python call context, YAML key paths or a locked package instance. Uncertain matches go to human review. Compare completed runs with matching source and scanner policies. The output lists `new`, `resolved`, `unchanged` (count) and `needs_review` for missing observations affected by incomplete matching evidence. A resolved finding means the current review no longer observes it. Verify the underlying change during remediation.

## Periodic execution on a VPS

The systemd unit runs as `scopeaudit`, with a private temporary directory, read-only system directories and a private state directory. The timer runs daily at **03:00 UTC** and also invokes recovery two minutes after boot. A persistent timer catches missed calendar runs. Install from the release archive on a fresh destination:

```bash
sudo apt-get install -y python3.12-venv
sudo useradd --system --user-group --home-dir /var/lib/scopeaudit --shell /usr/sbin/nologin scopeaudit
sudo install -d /opt/scopeaudit /etc/scopeaudit
sudo tar xzf scopeaudit-2.3.2.tar.gz -C /opt/scopeaudit --strip-components=1
sudo python3.12 -m venv /opt/scopeaudit/.venv
sudo /opt/scopeaudit/.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r /opt/scopeaudit/requirements.lock
sudo python3 /opt/scopeaudit/deploy/install_tools.py
sudo install -o root -g scopeaudit -m 0640 /opt/scopeaudit/examples/local-scope.json /etc/scopeaudit/scope.json
sudoedit /etc/scopeaudit/scope.json
sudo install -m 0644 /opt/scopeaudit/deploy/scopeaudit.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now scopeaudit.timer
sudo systemctl start scopeaudit.service
systemctl list-timers scopeaudit.timer
journalctl -u scopeaudit.service -n 30
```

Grant the service user directory traversal and read access to the selected inputs (for example a read-only checkout under `/srv/review`). To inject keys via systemd, create `/etc/scopeaudit/keys.env` owned by root with mode 0600 and lines of the form `VARIABLE=value`. The service reads this optional file on activation. Use the same state and service identity for operational commands:

```bash
sudo -u scopeaudit /opt/scopeaudit/.venv/bin/python -I /opt/scopeaudit/auditctl --state /var/lib/scopeaudit status
```

SQLite stores the inventory and completed normalized results transactionally. A worker takes an exclusive job lock. Resume checks the original scope hash and its current validity, skips committed files, and verifies pending local inputs against their planned content hashes. `cycle` resumes an interrupted job and honors an operator pause. After completion its next scheduled invocation creates a new job. The default task deadline is 90 seconds, the active worker invocation has 3,600 seconds, and each unit allows one retry after a transient error. Limits are configurable in the scope. Cancellation terminates the worker's process group. Work on a consistent read-only checkout. Start a new job to incorporate changed files.

## Troubleshooting

| Symptom | Action |
|---|---|
| Grant missing, expired or changed | Inspect `status JOB` events, obtain a valid grant and start a new run. Standalone validation failures are logged in the SQLite events table under `validation`. |
| GitHub access refused | Ask the source owner to verify the selected repository, commit, run ID and fine-grained read permissions. |
| Input unavailable or changed | Check service-account permissions and links, then use a stable checkout for a fresh run. |
| Missing model explanation | Inspect coverage notes, key injection, model ID and service access. Install the selected Ollama model locally before use. |
| Worker disappeared | Use `status JOB` followed by `resume JOB` or let the timer invoke `cycle`. A terminal failure requires a new job. |
| Task timed out | Inspect the named input and review model/network latency. Adjust the authorized task or job limits in a new scope/run. |
| Hash or wheel error | Use the supported OS, interpreter and architecture. Check the package index connection and the supplied lock. |

A completed audit, including one with findings, exits with code 0. Configuration, authorization and terminal scan errors exit with code 2. Automation can inspect the JSON severity list to apply a release policy. Run the regression suite with `.venv/bin/python -m unittest discover -s tests -v`.

## GitHub publication

The repository includes [Apache-2.0 licensing](LICENSE), [contribution guidance](CONTRIBUTING.md), a [private vulnerability reporting policy](SECURITY.md), a pull request template, `.gitignore`, and an Ubuntu 24.04 [CI workflow](.github/workflows/ci.yml). CI installs the hash-locked Python packages and pinned scanner binaries, runs the regression suite, and exercises the bundled API, autonomous, web, service, workflow and link discovery loopback fixtures. It asserts weak/fixed outcomes, explicit scope skips and token redaction. No production target or account is part of CI.

The public source repository is [Ali133-7/scopeaudit](https://github.com/Ali133-7/scopeaudit). The example outputs are synthetic and are not live target findings. Report suspected project vulnerabilities through [SECURITY.md](SECURITY.md).

