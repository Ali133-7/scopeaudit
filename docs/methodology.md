# Evidence-led methodology coverage

ScopeAudit uses the stable [OWASP WSTG v4.2](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/) as a testing workflow reference, the [OWASP API Top 10 (2023)](https://api-security.owasp.org/editions/2023/en/0x11-t10/) as an API risk inventory, and [OWASP ASVS 5.0.0](https://asvs.owasp.org/) for applicable control references. The map is compiled offline from these versioned sources. It does not fetch a new methodology at runtime or send private code to a search engine. OWASP describes WSTG as adaptable guidance, not a certificate or one-pass checklist. ASVS identifiers are versioned because their meaning can change between releases.

The review cycle also follows the published [NIST SSDF 1.1](https://csrc.nist.gov/pubs/sp/800/218/final): prepare, protect software, produce well-secured software and respond to vulnerabilities. The [CISA vulnerability disclosure guidance](https://www.cisa.gov/sites/default/files/bod-20-01.pdf) calls for published in-scope systems and allowed testing types. A program's actual authorization and rules govern the run; a public methodology is not authorization.

## Review sequence

1. Record an explicit authorization reference, time window, exact origin, methods, paths, owned accounts and request budget. Run `validate` and inspect `workflow-plan` before traffic.
2. Inventory only approved source files, exact TCP ports and a local OpenAPI document. A discovered link or undocumented route is a candidate for owner approval, not permission to request it.
3. Run the approved static tools and bounded API/web cases. Keep scanner output and HTTP responses as data. Stop on access denials, rate limits, redirects or protection challenges as the runner specifies.
4. Use `api-risk-map` to compare documented operations and declared cases with all ten API risk categories and eleven stable WSTG domains. Its statuses describe **samples**, not whole-category assurance.
5. Connect each lead to a tool evidence ID, exact route or source location and a public reference. Separate scanner observations, model interpretation and human conclusions.
6. Fix an owned local snapshot or authorized service, rerun the same approved check and compare findings. A passing sample verifies only its declared route, role, parameter, state and control.

## Offline risk map

```bash
audit api-risk-map ./scope.json --repo fixture-api --file openapi.yaml --format md > risk-map.md
audit workflow-plan ./scope.json
audit workflow-run ./scope.json
# Use the API child ID listed in the parent workflow report.
audit api-risk-map ./scope.json --repo fixture-api --file openapi.yaml \
  --job API_CHILD_ID --format json > risk-map-with-evidence.json
```

The command reads only the approved local OpenAPI file and completed same-scope API job. It makes no target request. A workflow that selects `api_auto` also embeds the map in its Markdown, JSON and SARIF parent reports. The map includes documented-operation counts, declared case IDs, evidence IDs, a specific human review step and the official source for every category. `unassessed` means no mapped case; `manual_required` means a declared manual case with no automated evidence; `planned` means an automated case is declared but no matching completed check is attached; `lead`, `inconclusive` and `sample_passed` refer only to observed checks. No state means the whole risk is secure.

| API risk | Existing bounded evidence | Remaining review |
| --- | --- | --- |
| API1 Object authorization | Owned two-account object read | Other objects, methods, roles and states |
| API2 Authentication | Owned anonymous read; named session cookie | Login, recovery, MFA and token lifecycle |
| API3 Property authorization | Manual case | Readable and writable field policies by role |
| API4 Resource consumption | Manual case | Owner-approved limits without load testing |
| API5 Function authorization | Manual case | Sensitive function matrix by role |
| API6 Business flows | Manual case | Business invariants and state transitions |
| API7 SSRF | Manual case | Controlled callback and approved destination |
| API8 Misconfiguration | Named headers and cookie attributes | Header values, CORS, TLS and deployment context |
| API9 Inventory | Local OpenAPI operation inventory | Reconcile deployed versions and owners |
| API10 Third-party API trust | Manual case | Data validation at each third-party boundary |

The WSTG portion separately covers information gathering, configuration, identity, authentication, authorization, sessions, input validation, errors, cryptography, business logic and client-side behavior. SQL and HTML fixture indicators belong to input validation; they do not imply browser-executable XSS or coverage of every injection sink. WSTG's [cookie attribute test](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes/) and OWASP's [session guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) support the named `cookie_flags` check. It requests one exact approved GET route, examines only the named cookie's `Secure`, `HttpOnly` and declared `SameSite` attributes, and discards the cookie value. A missing cookie is `needs_review`, since the route may not issue it. `SameSite=None` can be declared when an owner has a documented cross-site need; this does not replace CSRF review.

The [OWASP CORS guidance](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html) explains why an origin header alone is insufficient to establish a browser-readable credentialed exposure. ScopeAudit therefore leaves CORS as a contextual review category rather than claiming a generic one-request proof. The same principle applies to DOM XSS, blind injection, business logic, race conditions and third-party data flows. These need application-specific fixtures and human interpretation. External scanners remain operator-run under their own approval and budget; ScopeAudit imports their results as leads.

The methodology links were reviewed on 2026-12-03. Recheck their current versions when updating the built-in map. The project’s [tool and license notes](tools.md) cover the scanner licenses; OWASP WSTG is published under CC BY-SA 4.0 and this implementation links to its guidance rather than embedding its text.
