# Scoped link discovery

## Coverage inventory and offline evidence

`audit web-crawl scope.json --depth 2 --output inventory.json` starts at the approved discovery seeds and follows HTML anchor links breadth-first. Depth zero visits only seeds. Depth is capped at five, and `discovery.max_requests` limits the entire inventory to at most ten GETs. Increase the example's one-request budget to visit any linked page. Each exact approved path is requested once, with no query string. The report lists HTTP status, depth, page hash, exclusions and truncated link lists. Errors and protection responses stop the command. A successful inventory can be saved to JSON. This command does not launch any downstream tools.

The following inputs work on `web-import` and on the approved `web_import` stage of `workflow-plan` and `workflow-run`. Each is optional. The web scope limits imported records by exact hostname and approved path prefix. Each source file is limited to 1 MiB.

| Option | Input and output |
| --- | --- |
| `--header-har captures.har` | Reads up to the lower of 500 entries and `web.max_urls`. Only scoped HTTP 2xx responses are eligible. A fixed Nuclei template classifies the presence of X-Content-Type-Options in a local snapshot containing the status and header-presence information. Counts include present, missing, and ineligible responses. A missing header creates a review finding. Header values and browser enforcement still require review. |
| `--sqlmap results.csv` | Reads the comma-separated results summary with the columns `Target URL,Place,Parameter,Technique(s),Note(s)`. Keeps scoped observations with a recognized input location, technique code and empty notes. Deduplicates observations by route, location and parameter. Query values, technique details and free-text notes are omitted from reports. |

```bash
python3 deploy/install_nuclei.py
audit web-import scope.json --header-har captures.har --sqlmap results.csv
audit export JOB_ID --format md --output review.md
```

Nuclei is an optional pinned Linux x86-64 download. Its analysis uses passive mode and the bundled header template. Existing Nuclei JSONL and ZAP JSON imports remain available. To include a TCP inventory in the same report, approve `service_scan` and `web_import` in the workflow and pass the same evidence files to both workflow commands.

## Workflow seed discovery

ScopeAudit 2.1 adds a read-only link intake step to an authorized workflow. This is a bounded seed fetch, not a general crawler. The operator names 1–10 exact `discovery.seed_paths`; each must already appear in `web_live.paths`. The application sends one GET to each seed at the exact `web_live.origin`. It does not request arbitrary linked URLs, follow redirects, change identity or bypass protection responses.

The URL inventory supports standard HTTPS (including an explicit port 443), an HTTP loopback fixture with a declared port, or an explicitly approved, credential-free public HTTP test origin on port 80. Other HTTPS ports are rejected at validation until the URL inventory can preserve their origin constraints end to end. Temporary connection failure pauses discovery for manual reachability review and operator-controlled resume.

## Policy and sequence

Copy [the expired example policy](../examples/hunt-scope.json) into a private working file. Replace the authorization reference and dates, exact IPv4 target and ports, origin, seed paths and exact live paths. `workflow.stages` can contain `service_scan`, `web_discover` and `web_check`; other approved stages can be included. When Nmap is selected, a closed origin port skips discovery and web checks.

```bash
audit validate ./my-hunt.json
audit workflow-plan ./my-hunt.json
audit workflow-run ./my-hunt.json
audit status JOB_ID
audit export JOB_ID --format md --output ./hunt-review.md
```

The plan shows the seed request cost and a ceiling for the later web checks. The exact link set is unknown until the seed responses arrive. `web_discover` then writes a hashed URL snapshot in the private state directory. `web_check` verifies that snapshot and chooses only routes on the exact `web_live.paths` list. Supplying `--urls` alongside `web_discover` is rejected so the operator can see which source controls selection. Use the existing operator-supplied URL workflow when an external list should be authoritative.

| Policy field | Limit and role |
| --- | --- |
| `seed_paths` | 1–10 unique, exact live paths. No wildcard or query string. |
| `max_requests` | 1–10, at least the number of seeds. One GET per seed. |
| `max_links` | 1–100 anchor links parsed per seed from at most 64 KiB of HTML. |
| `min_interval_ms` | At least 500 ms between seed requests. |
| `web_live.max_requests` | Separate, existing web check limit. Selection stays within this budget and at most 30 routes. |

Links are parsed as data. Only same-origin links matching `web.path_prefixes` become candidates. A linked path needs an **exact** `web_live.paths` approval before a web check; other paths are listed for review and never visited. Query values, response bodies and sensitive query parameter names are not stored in the generated URL list. The report records the seed response status, response hash, evidence ID, link counts, approved routes and skipped reasons. It does not claim that a linked route is vulnerable. Web checks report missing declared headers and inert HTML reflection leads that still need context review.

An unexpected 403, 429, 5xx, redirect, authenticated 401 or recognizable challenge stops without retry. Jobs keep completed seed checkpoints. On resume, the current grant and scope hash must match, and the generated URL snapshot hash is checked before a later web stage runs. A changed snapshot requires a fresh workflow. A separate model can interpret findings but cannot add routes, tools or requests.

Run the loopback-only [acceptance demo](../examples/run_hunt_demo.py) with `.venv/bin/python -B examples/run_hunt_demo.py ./hunt-demo`. It performs Nmap → link discovery → web check, then repeats after a fixture fix. Inspect its [plan](../example-results-hunt/plan.json), [weak report](../example-results-hunt/before.md) and [comparison](../example-results-hunt/comparison.json). The linked route withheld for path approval is never requested.
