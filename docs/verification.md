# ScopeAudit verification

## 2.3.0 methodology and cookie review · 2026-12-03

The Ubuntu 24.04 VPS candidate passed **90 unit tests** in 87.541 seconds with the pinned Python environment. New cases cover missing and corrected attributes on a named session cookie, an absent-cookie `needs_review` result, cookie-value exclusion from reports, bad scope fields, before/after comparison, all ten API risk categories and eleven WSTG domains, sample evidence, unassessed and manual gaps, disabled fixture cases, wrong-policy/scope rejection and rejection of autonomous evidence for another OpenAPI file with identical contents. Existing tests for rate-limit and protection stops also passed after the cookie-header adapter was made compatible with both live HTTP headers and test doubles.

The loopback-only Nmap → OpenAPI workflow demo produced **7 weak-fixture findings**, **0 after the simulated fix** and **7 resolved** comparison entries within **15 approved HTTP requests per run**. Its methodology map recorded **10 API risks and 11 WSTG domains**, with unsupported categories explicitly `unassessed`; OpenAPI operation coverage was **9 tested, 1 manual required**. The generator exported Markdown, JSON, SARIF and a separate JSON/Markdown risk map, then checked those files for demonstration bearer tokens. This is sample evidence from local fixtures, not proof of complete API or application security. [Map](../example-results-api-workflow/risk-map.md) · [Weak unified report](../example-results-api-workflow/before.md) · [Fixed report](../example-results-api-workflow/after.md) · [Comparison](../example-results-api-workflow/comparison.json).

## 1.7.0 autonomous assistant · 2026-12-02

Before edits, the unchanged 1.6.0 checkout passed **44 tests** on the Ubuntu 24.04 VPS. The final staged 1.7.0 archive passed **52 tests** in 56.582 seconds with the pinned Python environment, Semgrep 1.187.0 and OSV-Scanner 2.7.1. Eight focused autonomous tests also passed after the scheduling refinements. They cover exact OpenAPI selection, absent and templated path rejection, request-budget refusal before traffic, weak/fixed behavior, exported Markdown/JSON/SARIF, token redaction, model outage, changed OpenAPI input, halt and persisted pause on 429 and 403/challenge, resumed interruption and no same-day scheduled repeat.

The staged archive ran both bundled loopback acceptance generators. The expanded `run_auto_demo.py` completed separate static and API jobs before and after a simulated fix. Its API report had **7 findings before**, **0 after**, and **7 resolved** comparison entries within **15 requests per run**. The plan combined six explicitly approved automated fixture cases, one zero-request manual DOM review and one read-only header check selected from OpenAPI. It recorded **9 operations not automatically selected**, with reasons. [Auto plan](../example-results-auto-17/plan.json) · [Weak report](../example-results-auto-17/before-api.md) · [Fixed report](../example-results-auto-17/after-api.md) · [Comparison](../example-results-auto-17/comparison.json).

`run_api_demo.py` retained the explicit fixture suite: **7 findings before**, **0 after**, **7 resolved**, **15 requests per run**, and **1 manual_required** OpenAPI operation. Both generators checked for demo token leakage; a separate search of the published outputs found no demo tokens or VPS paths. [API weak report](../example-results-api-17/before.md) · [API fixed report](../example-results-api-17/after.md) · [Coverage](../example-results-api-17/coverage-after.json).

The timer calendar string parsed with `systemd-analyze calendar`, and the service and timer fields parsed locally. The CI YAML parsed with its autonomous acceptance step, and the pinned environment passed `pip check`. Full `systemd-analyze verify` could not confirm the service in the isolated staging path because `/opt/scopeaudit/.venv/bin/python` was not installed there; it also reported an unrelated unreadable host timer. The CI workflow was not executed on GitHub because no repository destination or remote was configured. No external target was scanned.

## 1.6.0 release verification · 2026-12-02

The unchanged 1.5.0 checkout passed **40 tests** on Ubuntu 24.04 before the extension. The 1.6.0 candidate passed **43 tests** using the pinned Python environment and installed Semgrep 1.187.0 and OSV-Scanner 2.7.1. A subsequent focused run passed **5 web-import tests**, including the case where a manual API review has no evidence ID and must not be correlated as scanner evidence. The staged archive with the 20-category catalog and detailed `tool-plan` passed **44 tests** in 56.247 seconds. The pinned environment passed `pip check`; the CI workflow parsed as YAML. The loopback demo also completed again from that staged archive.

The loopback-only `examples/run_api_demo.py` exercise produced **8 checks** and **15 HTTP requests** on each run. The weak fixture yielded **7 findings** (owner/peer access, anonymous access, query and JSON SQL indicators, inert HTML reflection, missing required headers, and stored HTML script output). The fixed fixture yielded **0 findings**; comparison marked all **7 resolved**. A DOM XSS review remained `needs_review` and used **0 requests**. OpenAPI coverage mapped **10 operations**: **9 tested**, **1 manual_required**, **0 uncovered**. Markdown, JSON and SARIF files were exported; SARIF contains 7 before results. The generator and a separate output search found neither disposable bearer token in exported files. [Weak report](../example-results-api-16/before.md) · [Fixed report](../example-results-api-16/after.md) · [Coverage](../example-results-api-16/coverage-after.json) · [Comparison](../example-results-api-16/comparison.json).

These results describe only the declared synthetic fixtures. A `manual_required` case remains open until an authorized reviewer records application-specific evidence. CI workflow syntax and GitHub-hosted execution have not been verified in a GitHub repository yet.

## 1.5.0 API testing extension · 2026-12-02

Baseline before edits: **34 tests passed** on the existing Ubuntu 24.04 VPS virtual environment. The local Windows interpreter lacked PyYAML, so its attempted discovery produced import errors; this was an environment dependency gap, not a failing application assertion.

After the changes, the isolated VPS checkout passed **40 tests** with the existing pinned Semgrep 1.187.0 and OSV-Scanner 2.7.1 binaries selected through `SCOPEAUDIT_TOOLS`. The new tests cover vulnerable and fixed JSON-body SQL fixtures, vulnerable and encoded inert HTML reflection, scope and budget rejection, OpenAPI operation mapping, rejected aliases and duplicate keys, actual loopback HTTP, CLI exports and before/after comparison. After a final URL-case linking adjustment, the three `test_web_methodology.py` tests passed again.

`examples/run_api_demo.py` ran on loopback only. The weak fixture returned **5 failed checks and 5 findings** within **12 requests**. The fixed fixture returned **5 passed checks and no findings** within **12 requests**; comparison marked all 5 resolved. The approved OpenAPI document contained 7 operations, and the completed job mapped evidence to all 7. The demo generator checked that its exported files contained neither disposable bearer token. [Weak report](../example-results-api-15/before.md) · [Fixed report](../example-results-api-15/after.md) · [Coverage](../example-results-api-15/coverage-after.json) · [Comparison](../example-results-api-15/comparison.json).

The demo tests the declared fixtures, not a third-party service. It does not establish coverage of browser-executed XSS, blind SQL injection, SSRF, file uploads or business logic in arbitrary applications.

## 1.1.0 release verification

Ubuntu 24.04 on WSL 2, x86-64, CPython 3.12. The unchanged 1.0.0 suite passed all 14 tests before the first edit (58.790 seconds). The release used the project's pinned Python environment and the actual Semgrep 1.187.0 engine and OSV-Scanner 2.7.1 Linux binary.

## End-to-end run

A locally committed Git fixture was audited before and after three changes. The baseline job was `7caae82ea5a04c09` at commit `7c5afa8e9fba552f2fa0e0556f75ff5755f57773`. The fixed job was `88aeb5c80ef44c4f` at commit `41537e32e16477bb2030e89531b8d2b98568f828`. The report includes the SHA-256 of each file actually rechecked. The demo database contained one real public npm advisory. Production database provisioning is documented in the operator guides.

| Original observation | Recheck on the fixed file | Result |
|---|---|---|
| Bandit B501 and Semgrep found certificate verification disabled | Re-identified the same Requests call, read literal True, and reran both static scanners | Passed |
| The build job requested write-all | Parsed the corrected workflow and matched its effective token map to the owner's contents-read requirement | Passed |
| OSV-Scanner matched semver 7.5.1 to GHSA-c2qf-rxjj-qqgw | Located semver 7.5.2 in the same lock entry, compared the documented branches and reran the scanner offline on the lock | Passed |

Public online research retrieved OSV, GitHub Advisory Database, the official CNA record and OWASP ASVS. A separate live package query also retrieved maintainer release metadata. Each reference records its source and retrieval time. [Public package research](../example-results/public-research.json)

Local Ollama ran qwen2.5-coder:7b for all three original findings. A temporary loopback-only relay joined the Ubuntu CLI to the Windows-hosted Ollama process during this test. The machine-validated JSON responses and actual model suggestions are included in the example. One suggestion incorrectly called semver 7.5.1 patched. Another discussed filesystem permissions for a workflow token. Both suggestions are marked for human review with a reason. The three fix verification outcomes derive from the tool evidence independently. The hosted providers were exercised with transport fixtures. [Verified Markdown](../example-results/report.md) · [Verified JSON](../example-results/report.json) · [Verified SARIF](../example-results/report.sarif)

## Tests executed

Run from the project root with the locked environment and installed native scanners.

```bash
.venv/bin/python -m unittest discover -s tests -v
```

The execution log below names each release test. Subtests include a detection case and a safe counterpart in each of Python, JavaScript and TypeScript, a vulnerable and fixed npm lock, and positive and negative job-permission maps. The provider contract test also rejects a claim citing a foreign evidence ID.

```text
test_changed_pending_input_refused (test_platform.Platform.test_changed_pending_input_refused) ... ok
test_deadline_and_retry_budget (test_platform.Platform.test_deadline_and_retry_budget) ... ok
test_expiry_during_unit (test_platform.Platform.test_expiry_during_unit) ... ok
test_github_blobs_checks_and_denial (test_platform.Platform.test_github_blobs_checks_and_denial) ... ok
test_missing_expired_future_and_traversal (test_platform.Platform.test_missing_expired_future_and_traversal) ... ok
test_operator_stop_and_resume (test_platform.Platform.test_operator_stop_and_resume) ... ok
test_provider_failure_preserves_core_finding (test_platform.Platform.test_provider_failure_preserves_core_finding) ... ok
test_provider_payloads_require_opt_in (test_platform.Platform.test_provider_payloads_require_opt_in) ... ok
test_refuses_link_replacement_after_discovery (test_platform.Platform.test_refuses_link_replacement_after_discovery) ... ok
test_report_only_scope_and_locationless_result (test_platform.Platform.test_report_only_scope_and_locationless_result) ... ok
test_reports_scope_redaction_and_comparison (test_platform.Platform.test_reports_scope_redaction_and_comparison) ... ok
test_revocation_during_execution (test_platform.Platform.test_revocation_during_execution) ... ok
test_sigkill_resume_and_concurrent_lock (test_platform.Platform.test_sigkill_resume_and_concurrent_lock) ... ok
test_yaml_and_untrusted_requirements (test_platform.Platform.test_yaml_and_untrusted_requirements) ... ok
test_ambiguous_repeated_calls_require_review (test_v11.Release11.test_ambiguous_repeated_calls_require_review) ... ok
test_ci_exact_job_policy (test_v11.Release11.test_ci_exact_job_policy) ... ok
test_distinct_matching_calls_and_line_movement (test_v11.Release11.test_distinct_matching_calls_and_line_movement) ... ok
test_flow_is_atomic_and_in_scope (test_v11.Release11.test_flow_is_atomic_and_in_scope) ... ok
test_model_cannot_clear_an_affected_lock (test_v11.Release11.test_model_cannot_clear_an_affected_lock) ... ok
test_osv_lock_pair_and_verification (test_v11.Release11.test_osv_lock_pair_and_verification) ... ok
test_public_research_guards (test_v11.Release11.test_public_research_guards) ... ok
test_semgrep_language_pairs (test_v11.Release11.test_semgrep_language_pairs) ... ok

----------------------------------------------------------------------
Ran 22 tests in 132.522s

OK
```
