# Changes

## 2.3.2 · 2026-12-04

Added `target-check` for a bounded, exact-scope DNS and TCP diagnosis. It reports DNS mismatch or failure without contacting an unapproved IP, and records one or two attempts per declared port according to the network retry policy. Temporary web and discovery connection failures now pause jobs for operator-controlled resume; HTTP protection responses still stop without retries. Added explicit, credential-free `web_live.allow_http` for authorized public test sites on port 80, with exact path and request ceilings unchanged. Added positive and negative policy tests, connection-pause/resume tests and a current test-site diagnostic example.

## 2.3.1 · 2026-12-04

Correlate imported Nuclei/ZAP observations with API checks only when the exact scheme, host, port, vulnerability class, route and relevant parameter match. Validate the completed API child report's scope and policy digest before attaching it to web plans or imports. Keep HTTP and HTTPS URL inventory entries separate and prevent a route listed for another origin from being replayed to a live origin. Added regression tests for mixed origins, classes and parameters. An authorized, bounded `testphp.vulnweb.com` VPS trial is archived in `example-results-vulnweb-20261204`; TCP ports 80 and 443 were filtered from that VPS, so the trial produced no live vulnerability finding.

## 2.3.0 · 2026-12-03

Added an offline, evidence-led API risk map for all ten OWASP API Top 10 (2023) categories and eleven stable WSTG v4.2 domains. It binds declared OpenAPI operations and approved cases to actual API check evidence while displaying unassessed and manual gaps without claiming complete security. The map is available through `api-risk-map` and embedded in autonomous and unified workflow reports. Added a one-request `cookie_flags` check for an explicitly named session cookie's Secure, HttpOnly and declared SameSite policy; cookie values are discarded. Expanded manual review categories for property/function authorization, injection variants, cookie and cache behavior. Added official-source methodology guidance, weak/fixed and hostile-policy tests, and updated bilingual docs and CI.

## 2.2.0 · 2026-12-03

Integrated the existing deterministic OpenAPI review into the authorized workflow as `api_auto`. The planner shows exact selected checks, skipped operations, spec hash, per-stage request cost and a total HTTP request ceiling. A completed Nmap inventory can gate the separately approved API origin, while the unified report preserves API evidence, the automatic plan and same-route correlation. `api_auto` and `api_test` are mutually exclusive to avoid duplicate requests. Fixed correlation for stored-fixture cases that use `write_path`. Added exact-scope policy tests, a weak/fixed Nmap → OpenAPI loopback acceptance run, and bilingual operating documentation. No new targets or exploit techniques are inferred from the API description.

## 2.1.0 · 2026-12-03

Added an exact-seed, read-only `web_discover` stage to the authorized workflow. It extracts same-origin paths and query names from bounded HTML responses, discards values and bodies, and passes a hashed, budgeted URL snapshot to the existing web checks. Linked routes not on the exact live path allowlist remain candidates and are never visited. Added per-seed checkpoints, protection-stop behavior, snapshot integrity on resume, weak/fixed loopback acceptance tests, Markdown/JSON/SARIF examples, and bilingual operating documentation. The unified report now retains the actual web check plan so comparisons can attribute a passing rerun to the correct lead.

## 2.0.0 · 2026-12-03

Added `workflow-plan` and `workflow-run` for an exact, authorized target and fixed-order stage selection. The engine checkpoints child jobs, resumes completed stages, gates approved web/API checks on observed open TCP ports, passes Nmap service evidence to opt-in public NVD research and approved API evidence to external result intake, and exports one Markdown/JSON/SARIF report with stage status, skipped reasons and related route observations. Added loopback end-to-end and policy/checkpoint tests. External Nuclei/ZAP tools remain operator-run; no arbitrary crawling or exploit execution was added.

## 1.9.0 · 2026-12-03

Added an exact-address TCP service workflow: offline `service-plan`, bounded two-stage `service-scan` using separately installed pinned Nmap, and scope-filtered `service-import` for existing XML. A separate opt-in `service-research` uses only public versioned CPEs in NVD's CVE API and reports low-confidence CVE candidates with Nmap and NVD evidence. Restricted hosts to literal IPv4 addresses and declared TCP ports; no network expansion, OS guessing or user-selected NSE scripts. Added per-target checkpoints, resumable scans, redacted Markdown/JSON/SARIF inventory, hostile-XML and public-query tests, a real loopback Nmap acceptance run and bilingual operator documentation. Nmap is not redistributed in the release archive and retains its NPSL terms.

## 1.8.0 · 2026-12-02

Added an exact-path, read-only `web-check-plan` and `web-check` workflow over an operator-supplied, scope-filtered URL list. The runner sends only baseline GET requests and inert HTML reflection markers on approved nonsensitive query names, with fixed request/interval/response limits, environment-only credentials and immediate protection stop. It records evidence IDs, skipped routes and parameters, model-optional triage, three report formats, and resumable job state. Comparison now links a passing live check to the same route and parameter before marking a lead resolved. Added loopback weak/fixed acceptance coverage. These observations are leads, not claims of exploitability or complete target coverage.

## 1.7.0 · 2026-12-02

Added `auto-plan` and `auto-audit` for deterministic selection of concrete GET operations from a locally approved OpenAPI document and an explicit live path allowlist. The assistant can run separately approved fixture cases and, with `--with-static`, a static repository job before API traffic. Added a minimum request interval, a 60-request autonomous cap, and immediate halt without retry on rate limits, unexpected 403 responses, redirects, service errors, invalid authenticated sessions and recognizable protection challenges. Automatic plan, skipped operations, evidence, optional evidence-linked model interpretation and reports persist as jobs. Added an optional `auto-cycle` systemd timer that leaves protection-paused jobs untouched, plus loopback weak/fixed acceptance evidence and CI coverage. The platform does not crawl arbitrary targets or bypass protection controls.

## 1.6.0 · 2026-12-02

The manual catalog now has 20 categories spanning sessions, input validation, CORS, redirects, API inventory, WebSockets, sensitive data and logging as well as the existing security review areas.

Added a fixed test catalog and bounded anonymous-access and response-header checks to the local fixture API runner. Application-specific authentication, authorization, CSRF, DOM XSS, SSRF, uploads, business logic, races, limits, cryptography, error handling and third-party trust cases can be declared as `manual` cases. They make coverage gaps visible as `manual_required` without claiming an automated test or sending a request. Expanded loopback weak/fixed examples, exports and regression tests. Added Apache-2.0 licensing and GitHub contribution, security and CI files. No general-purpose active scanner is launched by the application.

## 1.5.0 · 2026-12-02

Added bounded JSON-body SQL fixture checks and inert HTML reflection checks to the existing live API runner. Added offline OpenAPI operation coverage with optional same-scope job evidence, roles and uncovered-operation counts. Expanded the loopback fixture and tests for vulnerable/fixed behavior, CLI export and comparison. This release does not add broad automatic crawling or exploit execution.

## 1.4.0 · 2026-12-02

Added a bounded Nuclei JSONL and ZAP Traditional JSON importer with exact web scope filtering, stripped request/response data, distinct per-tool findings, cross-tool correlations, optional same-scope API evidence links, persisted jobs and Markdown/JSON/SARIF exports. External scanners remain separately operated.

## 1.3.0 · 2026-12-02

Added an offline, scope-filtered web methodology intake for operator-supplied URL lists. It strips query values, rejects unapproved hosts and paths, deduplicates routes and records provenance and skip counts. Matching approved API cases can link completed job evidence by scope hash. Added staged guidance for waybackurls, kxss, Katana and Nuclei. External crawling or active testing remains operator controlled.

## 1.2.1 · 2026-12-02

Added `tool-plan` guidance for approved API cases: built-in checks plus optional sqlmap or OWASP ZAP manual workflows. The command does not execute external tools or expose test-account tokens.

## 1.2.0 · 2026-12-01

Added time-bound, explicit fixture API checks for two-account access, Boolean SQL injection indicators, and stored HTML script elements. Added environment-only test credentials, request and response limits, redirect/proxy refusal, cleanup, persisted reports, comparison and restartable API jobs. Added bilingual operation instructions, a loopback HTTP fixture, and isolated acceptance tests. The development WSL environment cannot connect to its own loopback listener, so its direct transport test is skipped; the fixture server was smoke-tested on Windows and no remote API was tested.

## 1.1.0 · 2026-12-01

Added structurally matched findings, scoped evidence and SARIF flows, native Semgrep and offline OSV-Scanner, cached opt-in public advisory research, validated evidence-linked model assessments and three local fix verification templates. Historical reports remain exportable. Finish interrupted 1.0 jobs with the original runtime or start a fresh 1.1 scan.

## 1.0.0 · 2026-11-30

1. **Scope and authorization.** Added time-bounded local grants, per-repository source categories, descriptor-relative reads, exact GitHub commit/blob reads and approved CI check annotations.
2. **Analysis and reporting.** Added Bandit, credential detectors, optional PyPI advisory lookup, deployment and OpenAPI rules, SARIF evidence import, ASVS references, ranked JSON/Markdown/SARIF reports and completed-run comparisons.
3. **Provider integration.** Added optional OpenAI, Anthropic, Gemini and loopback Ollama adapters, protected credentials and an explicit policy for masked Python excerpts.
4. **Operations.** Added SQLite checkpoints, exclusive workers, scoped retry budgets, cancellation, resumption and a daily systemd timer with boot recovery.
5. **Delivery.** Added a hash-locked Ubuntu installation, an isolated demo generator, bilingual operator guides, regression tests and reports from a real local fixture review.

