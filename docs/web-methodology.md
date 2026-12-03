# Scoped web methodology

`web-plan` is an offline bridge between operator-run reconnaissance and ScopeAudit's approved fixture checks. It reads a supplied UTF-8 URL list as data, accepts only exact hosts and path prefixes in a time-limited scope, removes every query **value**, deduplicates by scheme, host, port, path and parameter names, and records a SHA-256 of the supplied list. It makes no web requests. Archived URLs are historical leads, not authorization to test a live service.

```bash
cp examples/web-scope.json ./web-scope.json
# Fill the authorization reference, valid dates, exact hosts and path prefixes.
audit web-plan ./web-scope.json --urls ./examples/archived-urls.txt --source waybackurls > web-plan.json
```

If the same scope file also contains approved `dynamic` cases, add `--job COMPLETED_API_JOB` to attach that job's status, evidence ID and finding ID to matching routes. The command requires a completed API child report with the same scope hash and API test policy. Exact scheme, host and port must match. URL discovery alone never creates a vulnerability finding.

| Stage | Candidate tools | Decision before continuing |
|---|---|---|
| Collect | `waybackurls` for archived URLs; Katana for live crawling | The operator obtains only data approved by the engagement. Katana sends live requests and needs a separate crawl budget. |
| Filter | ScopeAudit `web-plan` | Review accepted, duplicate, invalid and out-of-scope counts. Query values are not exported. |
| Triage | Human review; `kxss` only as a reflection lead | A reflected parameter is not proof of XSS. The upstream `kxss` README explicitly notes false positives and unfinished special-character checks. |
| Validate | Declared `api-test` cases; optional sqlmap, ZAP or selected Nuclei templates | The operator chooses the exact target, account, template or parameter and request budget. ScopeAudit does not execute these external active tools. |
| Report | ScopeAudit JSON/Markdown/SARIF for completed fixture checks | Promote a lead only after a reproducible check and evidence review. |

The catalog reports `waybackurls` and `kxss` as **license not declared in the reviewed upstream repositories**, so this release does not redistribute either binary. Katana and Nuclei are MIT licensed. Nuclei runs selected templates against targets; avoid a broad template set or automatic updates during a bounded engagement. Its JSONL can include complete requests and responses, so treat it as sensitive input. ScopeAudit imports user-provided SARIF for static findings and Nuclei JSONL or ZAP Traditional JSON for scoped web observations. It never turns archived URLs into executable requests. [waybackurls](https://github.com/tomnomnom/waybackurls) · [kxss notes](https://github.com/tomnomnom/hacks/blob/master/kxss/README.mkd) · [Katana scope controls](https://github.com/projectdiscovery/katana) · [Nuclei template and rate controls](https://github.com/projectdiscovery/nuclei-docs/blob/main/docs/nuclei/get-started.md)

## External result correlation

`web-import` accepts Nuclei JSONL and ZAP Traditional JSON, one file per format. It reads at most 1 MiB per file, drops raw requests, responses, payloads, descriptive HTML and query values, and rejects out-of-scope locations. Results retain tool, rule ID, severity, confidence, origin, host, path, optional parameter and source SHA-256. It keeps separate findings for separate tool rules, and creates a `needs_review` correlation for observations sharing the exact origin, path, parameter and category. The category is inferred from the tool's tag or alert label and is therefore a review aid, not a verified classification. Use `--api-job` to link a completed built-in API check from the same scope and test policy; an API check is linked only when its issue class and relevant parameter also match. [Nuclei JSONL documentation](https://github.com/projectdiscovery/nuclei-docs/blob/main/docs/nuclei/get-started.md) · [ZAP Traditional JSON schema](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/)
