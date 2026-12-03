# Bounded live API checks and coverage

ScopeAudit executes only cases declared in a current, time-limited scope. The authorization reference must cover the exact HTTPS origin, methods, paths, test accounts, fixture data and request volume. The bundled example uses `127.0.0.1` and disposable tokens. An OpenAPI file describes candidate operations; it **does not** authorize requests by itself.

## Prepare an engagement

1. Copy `examples/api-scope.json` to a private directory. Replace the empty reference and expired dates with the actual grant and a short local operating window. Change `base_url` to the approved origin and keep `max_requests` within its limit.
2. List only test accounts you own or have explicit permission to use. Put bearer tokens in the named environment variables or a secret store, never in JSON, arguments or reports. Create disposable fixture objects and record their owner and expected marker.
3. Declare one case per route, method, parameter and role pair. A case is a **sample**, not coverage of every parameter or user role. Use an approved OpenAPI file and `api-coverage` to find missing operations.
4. Run `validate`, inspect `api-coverage`, then run `api-test`. Review every `failed` and `needs_review` outcome. Export Markdown, JSON and SARIF. Rerun the same scope after a fix and use `compare`.

```bash
audit validate ./scope.json
audit api-coverage ./scope.json --repo fixture-api --file openapi.yaml > coverage-before.json
audit api-test ./scope.json
audit api-coverage ./scope.json --repo fixture-api --file openapi.yaml --job JOB_ID > coverage-after.json
audit export JOB_ID --format json --output report.json
```

The `api-coverage` statuses are `uncovered` (no declared case), `planned` (case configured), `tested` (all mapped automated cases executed with a definite pass/fail), `partially_tested`, `needs_review` (an inconclusive automated case), and `manual_required` (an application-specific review step with no automated execution). It includes case IDs, account roles and real evidence IDs; a manual-only case has no tool evidence ID. A tested operation can still have untested parameters, content types, roles or application states. The command reads the approved local OpenAPI file without contacting the documented server.

## Built-in cases

| Type | Requests | Observation | Interpretation |
|---|---:|---|---|
| `access` | 2 | Owner and peer read one owner-created object | A peer seeing the marker is a fixture-level access failure; other roles and functions remain untested. |
| `anonymous_access` | 2 | Authenticated owner and anonymous caller read one owned object | An anonymous caller seeing the marker is a fixture-level access failure. |
| `sqli` with default `location: query` | 3 | Baseline and two fixed Boolean variants against one query parameter | A visibility difference is a SQL injection indicator on the declared fixture, not database enumeration. |
| `sqli` with `location: json` | 3 | The same variants in a JSON POST field | Use only a test endpoint whose POST is safe and repeatable. |
| `stored_xss` | 3 | Create one disposable note, inspect HTML, delete it | Raw script markup is a fixture-level finding; the runner does not execute a browser. |
| `html_reflection` | 1 | Send one inert custom HTML tag to a query parameter | Raw markup is an HTML injection lead. It does not prove executable XSS. |
| `headers` | 1 | Check approved response security-header names on one declared route | A missing header is a configuration lead; applicability and header values require review. |
| `cookie_flags` | 1 | Inspect only the named session cookie on one approved GET response | Missing `Secure`, `HttpOnly` or the declared `SameSite` value is a session configuration lead. An absent cookie needs review; its value is never stored. |
| `manual` | 0 | Record a category, approved route, review step and success criterion | Produces `needs_review` and `manual_required` coverage; it does not send a request or claim a vulnerability. |

Run `audit test-catalog` to list the fixed automated cases and all 25 manual review categories. They include authentication, object/property/function authorization, sessions, CSRF, DOM XSS, injection variants, uploads, CORS, redirects, business logic, races, resource limits, API inventory, WebSockets, cryptography, cache and cookie behavior, error handling, sensitive data, logging and third-party trust. The operator must gather application-specific evidence under the separate authorization before marking such a review complete.

The application allows at most 200 requests per explicit `api-test` run, a 64 KiB response, ten seconds per HTTP request, no redirect following and no environment proxy. An optional `min_interval_ms` adds 0–5,000 ms between requests; autonomous mode requires at least 200 ms and caps the combined run at 60 requests. A rate limit, unexpected 403, redirect, service error, invalid authenticated session or recognizable protection challenge stops without retry. An explicitly expected 403 in an object-access fixture remains test evidence. It records response status and Boolean facts; raw response bodies, test markers and bearer tokens are excluded from reports. Stop/resume repeats API cases, so fixture creation must be safe to repeat and cleanup must be checked after interruption.

## What broader testing needs

For a real application, enumerate documented and observed routes, methods, content types, fields, roles and object states. Add cases for each authorized sample; use `api-coverage` to expose route gaps. Browser-confirmed reflected and DOM XSS, blind injection, CSRF, SSRF, file uploads, race conditions and business logic need separate, reviewed test methods and often a dedicated staging fixture. ZAP and sqlmap are **operator-run options** described in `docs/tools.md`; ScopeAudit does not launch their active modes. Imported Nuclei or ZAP results remain leads until their evidence and impact are reviewed. Never interpret an empty result set as proof of a secure application.
