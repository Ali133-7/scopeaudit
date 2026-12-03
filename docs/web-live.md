# Bounded live web review

This workflow is useful when an authorized researcher has a URL inventory but no source-code access. It checks a small, exact set of routes and records reproducible HTTP observations. It does not turn an archived URL into permission to test a live site.

## Configure

Copy [`examples/web-live-scope.json`](../examples/web-live-scope.json) to a private working location. Replace the expired example grant with the actual written authorization reference and time window, set the exact approved host and path prefixes in `web`, and set the **same** host plus exact paths in `web_live`. The example origin is a placeholder. HTTPS is the default for external hosts; loopback may use HTTP. An explicitly authorized public test site may use standard HTTP port 80 with `allow_http: true` and no `token_env`. A URL list may contain other hosts or paths; they are counted as out of scope and receive no request. A listed route must also appear in `web_live.paths` before any live request is made.

`web_live` fields:

| Field | Meaning |
| --- | --- |
| `origin` | One exact approved origin; no embedded credentials, path, query or fragment. |
| `paths` | 1–30 literal paths within approved `web.path_prefixes`. No templates or wildcards. |
| `required_headers` | 1–8 lowercase names from `strict-transport-security`, `content-security-policy`, `x-content-type-options`, `referrer-policy`, `cache-control`. Presence is checked on HTTP 200 only. |
| `max_requests` | Total cap 1–50; the plan must fit before execution. |
| `min_interval_ms` | At least 500 and at most 5000 ms between requests. |
| `reflect_queries` | Boolean. If true, try at most two nonsensitive query names per route with an inert HTML element. |
| `token_env` | Optional name of a bearer-token environment variable. Never put its value in the scope or URL list. |
| `allow_http` | Optional `true` only for an external, credential-free HTTP test origin on port 80. No bearer token may be configured. |

The URL list is a UTF-8, regular, single-link file of at most 1 MiB. `web.max_urls` caps its line count. Query **names** are used for candidate selection; query **values** are discarded and never replayed. Parameter names resembling credentials or session data are skipped. Duplicate routes are removed by the inventory step. A route from the list is sent only to the configured `origin`, so the origin is the sole live destination.

```bash
export SCOPEAUDIT_OWNER_TOKEN='disposable-test-account-token'
audit validate ./web-live-scope.json
audit web-check-plan ./web-live-scope.json --urls ./approved-urls.txt
audit web-check ./web-live-scope.json --urls ./approved-urls.txt
audit status JOB_ID
audit export JOB_ID --format md --output ./web-review.md
audit export JOB_ID --format json --output ./web-review.json
audit export JOB_ID --format sarif --output ./web-review.sarif
```

The plan is offline. It shows selected and skipped routes, request cost, input SHA-256 and coverage counts. Review it before running `web-check`. Jobs persist in `--state`, can be inspected with `status`, stopped with `stop`, and resumed with `resume`. A resumed job checks the original scope and URL-list hashes and repeats the bounded GET observations from the start. A temporary connection failure pauses the job with a fixed, redacted reason; first run `target-check` and review target availability, then resume manually under the same current authorization. Protection-related pauses never retry automatically. TLS certificate failures remain failures requiring a policy or certificate correction, not a bypass.

## Interpret

`WEB-MISSING-HEADERS` means a declared header **name** was absent from an HTTP 200 response. Confirm that the header applies to that response and inspect its value manually. `WEB-HTML-REFLECTION` means an inert HTML element appeared unencoded in an HTML response. It is a lead for browser-context review, not proof of script execution or XSS. Every finding has a tool evidence ID, request status and bounded Boolean/header facts. The optional model receives those facts and public references, with no response body or original query value, and cannot choose or run checks. If the model is unavailable, tool findings remain.

Compare a weak run with a fixed run using `audit compare BEFORE_JOB AFTER_JOB`. A web finding is called resolved only if the same exact route and relevant check passed in the fixed run with the same policy and URL-list digest. Skipped or inconclusive checks remain `needs_review`. Exported reports omit bearer tokens, raw bodies and original query values. The private URL list and SQLite state still need access controls.

## Troubleshoot

- `Authorization expired`: renew the grant and start a new job. Do not alter a running job's grant.
- `No bounded live web routes selected`: check the exact host, path prefixes and `web_live.paths` against the URL list.
- `Live request budget cannot cover selected routes`: narrow the exact paths or query review; the cap remains 50.
- `Approved web test credential is missing`: set the named environment variable in the process or service manager.
- `Protection or service-limit response received`: the job is paused without retry. Review the program rules and response with the source owner before any later resume.
- `Approved live web origin temporarily unreachable`: inspect `audit target-check ./scope.json`, DNS and the exact TCP port; the job is paused and can be resumed after reachability returns under the unchanged current scope.
- `Plain HTTP requires explicit opt-in`: use HTTPS where available, or set `allow_http: true` only for an authorized public test host on port 80 without `token_env`.
- `Approved origin TLS certificate validation failed`: correct the certificate or origin; certificate verification is never disabled by the retry path.
- `URL evidence changed`: restore the original input for resume or create a fresh job and review its new plan.

Run `python3 -B examples/run_web_check_demo.py ./new-web-demo` for a local weak/fixed walkthrough. The example deliberately detects missing response headers and raw inert HTML reflection, then shows successful fixed checks. It sends no request to an external target.
