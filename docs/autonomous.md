# Authorized autonomous review

ScopeAudit 1.7.0 chooses a fixed, low-impact review plan from an approved local OpenAPI document. The operator still supplies an authorization reference and time window, an exact test origin, named test accounts, and concrete live paths. The document is an inventory, not permission to send requests. The model may interpret a completed finding but never selects or runs a tool.

## Policy

Copy `examples/auto-scope.json` to a private working location. Set a real authorization reference and dates, the approved repository root and OpenAPI file, the exact HTTPS test origin (or loopback fixture), the account token environment variable, and each concrete GET path allowed for automatic review. The example's expired authorization prevents accidental use.

| Field | Meaning |
|---|---|
| `autonomous.repo`, `openapi_file` | A local repository and OpenAPI file already approved under `repos`. Remote GitHub source cannot be used for this live plan. |
| `paths` | Up to 30 exact, concrete GET routes. No wildcard, path parameter, query string or inferred subdomain. Each must exist as a GET operation in the selected document. |
| `account` | A named `dynamic.accounts` test account; its token is read from its `token_env` at request time. |
| `required_headers` | One to eight allowed security header names. A missing name is a low-severity configuration lead. Values and applicability need human review. |
| `max_requests` | Hard cap of 1–60 requests for the combined autonomous and explicitly approved fixture cases. The planned cost must fit before any request. |
| `min_interval_ms` | Minimum 200–5,000 ms between request starts. |
| `include_approved_cases` | If true, include only the exact cases already declared in `dynamic.cases`. Manual cases add no request and remain `needs_review`. |

The application accepts only known case types and fixed HTTP operations. It rejects unknown scope fields, OpenAPI aliases or duplicate mapping keys, unavailable local files, absent GET paths, and a plan over budget before network traffic.

## Operate

```bash
export SCOPEAUDIT_OWNER_TOKEN='disposable-test-token'
audit validate ./auto-scope.json
audit auto-plan ./auto-scope.json > plan.json
audit auto-audit ./auto-scope.json --with-static
# The last command returns {"static_job":"...","api_job":"..."}.
audit status API_JOB_ID
audit export API_JOB_ID --format md --output ./auto-review.md
audit export API_JOB_ID --format json --output ./auto-review.json
audit export API_JOB_ID --format sarif --output ./auto-review.sarif
```

Without `--with-static`, `auto-audit` returns one API job ID. With it, the application completes the repository scan first and sends API traffic only if that scan completes. It stores separate reports and IDs, so a reader can distinguish source findings from observed HTTP checks. `auto-plan` sends no request. Run `compare BEFORE_API_JOB AFTER_API_JOB` after a fix under the same scope and policy. A resolved finding means the specific check passed on the second run; it does not certify the whole application.

From ScopeAudit 2.2, the same policy can be selected as `api_auto` in `workflow.stages`. This places it after an optional exact TCP inventory and before approved web stages, with a single parent report and resumable child jobs. It is mutually exclusive with `api_test` in that workflow. The existing `auto-plan` and `auto-audit` commands remain available for a standalone run. See the [integrated workflow](workflow.md) and [loopback example](../examples/api-workflow-scope.json).

From 2.3, standalone and unified autonomous reports also include the offline [methodology map](methodology.md). The map ties sample check evidence to OWASP API Top 10 and WSTG areas and leaves application-specific gaps unassessed or for manual review. It does not expand the live plan.

## Optional VPS schedule

After installing ScopeAudit and creating a real, time-limited grant, install the separate systemd timer. It is not enabled by default. The example scope needs its repository root, origin, paths and authorization replaced before enabling it.

```bash
sudo install -o root -g scopeaudit -m 0640 /opt/scopeaudit/examples/auto-scope.json /etc/scopeaudit/auto-scope.json
sudoedit /etc/scopeaudit/auto-scope.json
sudo install -m 0644 /opt/scopeaudit/deploy/scopeaudit-auto.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now scopeaudit-auto.timer
systemctl list-timers scopeaudit-auto.timer
journalctl -u scopeaudit-auto.service -n 30
```

The optional timer invokes `auto-cycle` daily at 04:00 UTC and five minutes after boot. It resumes an interrupted job, starts a new run after a completed or failed one only on a later UTC day, and leaves a protection or operator-paused job untouched on later ticks. This prevents boot and calendar ticks from doubling the scheduled daily budget. It never silently retries a WAF or rate-limit response. The grant must still be valid at each run. Use `status JOB_ID` to inspect a pause and `resume JOB_ID` only after an authorized operator decision. The existing static timer is separate; enable it as documented in the main README if periodic repository review is also wanted.

The plan lists selected checks and operations not automatically selected, with reasons. JSON and SARIF retain the plan and the scanned OpenAPI SHA-256. Markdown lists request cost, selected checks and skipped paths. Each HTTP check records only status, Boolean observations and an evidence ID, not response bodies or bearer tokens.

## Protection and recovery

The runner disables redirects and environment proxies and limits responses to 64 KiB. It stops without retry on HTTP 429, 3xx, 5xx, an unexpected 403, a 401 from a named account, or recognizable CAPTCHA and challenge responses. A 403 explicitly expected from the peer in a declared object-access fixture is handled as test evidence. A protection stop leaves the job `paused` with a generic reason in `status`; the application never changes IPs, accounts, headers or rate to circumvent it. Inspect the program rules and ask the owner before an explicit `resume`. Resume repeats the approved cases from the start, so fixture operations must be safe to repeat.

Only source files, approved scanner outputs and the selected OpenAPI document are treated as data. Neither the document nor a model response can add a path or launch a new tool. Hosted model use is optional and follows the `provider` setting. The auto report sends finding metadata and public references, not private response bodies or source snippets. Provider failure leaves the scanner result available and records a coverage note.

The automatic GET check detects missing declared header names, not all vulnerabilities. SQL, XSS and object-access fixture checks run only when individually configured under `dynamic.cases`; broader business logic, browser behavior, SSRF, uploads, roles and undocumented routes still need application-specific authorized review. Use `audit test-catalog` and `api-coverage` to make those gaps visible.

For a safe end-to-end example, run `python3 examples/run_auto_demo.py ./new-auto-demo`. It starts a temporary server on `127.0.0.1`, runs weak and fixed versions, exports both static and API reports in Markdown, JSON and SARIF, compares the API jobs, checks demo token redaction, then shuts the server down.
