# ScopeAudit review

Job **4585b7a8a4154f53** · 7 findings · 2 inputs

Authorization LOCAL-API-WORKFLOW-DEMO · Completed 2026-12-03T16:12:25+00:00

## Approved workflow

Exact target: 127.0.0.1

Planned HTTP request ceiling: 15

- service\_scan · Nmap · completed · job 1127600d9d294b7a · 0 findings
- api\_auto · ScopeAudit OpenAPI review · completed · job 73dde5e86051406d · 7 findings

## Web and API check results

- owned\_object · failed · The other account can read the owner&\#x27;s fixture. · http-b191ff4cf5a8ba57a0686eed
  - Observed: {&quot;other\_fixture\_visible&quot;: true, &quot;other\_status&quot;: 200, &quot;owner\_fixture\_visible&quot;: true, &quot;owner\_status&quot;: 200}
- anonymous\_object · failed · An anonymous request can read the owned fixture. · http-fcb355480acfccf1b42c6e79
  - Observed: {&quot;anonymous\_fixture\_visible&quot;: true, &quot;anonymous\_status&quot;: 200, &quot;owner\_fixture\_visible&quot;: true, &quot;owner\_status&quot;: 200}
- search\_fixture · failed · Boolean probes changed approved fixture visibility. · http-0d0a22e8c82d0c97d07408b8
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, false\], &quot;location&quot;: &quot;query&quot;, &quot;statuses&quot;: \[200, 200, 200\]}
- search\_json\_fixture · failed · Boolean probes changed approved fixture visibility. · http-2ace7115fa9e3bda0885a0a2
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, false\], &quot;location&quot;: &quot;json&quot;, &quot;statuses&quot;: \[200, 200, 200\]}
- reflected\_markup · failed · Inert marker appeared as raw HTML markup; review the output context. · http-9cfe26984fe3be908741dbe8
  - Observed: {&quot;encoded\_markup&quot;: false, &quot;html\_content\_type&quot;: true, &quot;raw\_markup&quot;: true, &quot;response\_status&quot;: 200}
- stored\_note · failed · The stored fixture appears as a script element in HTML. · http-bd0c7e9c6c7a9ad8eab0fca9
  - Observed: {&quot;cleanup\_status&quot;: 204, &quot;create\_status&quot;: 201, &quot;html\_encoded&quot;: false, &quot;raw\_script\_element&quot;: true, &quot;view\_status&quot;: 200}
- browser\_review · needs\_review · This category requires application-specific human evidence.
  - Observed: {&quot;category&quot;: &quot;dom\_xss&quot;, &quot;method&quot;: &quot;GET&quot;, &quot;path&quot;: &quot;/fixtures/manual-review&quot;, &quot;review\_step&quot;: &quot;Trace a controlled marker from a browser input to DOM sinks in an isolated test browser.&quot;, &quot;success\_criterion&quot;: &quot;Record the sink and browser result without exposing another user&\#x27;s data.&quot;}
- auto\_d7fef361c354f71b · failed · Declared response headers are missing. · http-dd82ce8e906ac63e5a815af3
  - Observed: {&quot;missing\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;required\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}

## Autonomous selection

Approved requests: 15 / 15 · Minimum interval: 200 ms

- owned\_object · access · /fixtures/item1 · 2 requests
- anonymous\_object · anonymous\_access · /fixtures/public-leak · 2 requests
- search\_fixture · sqli · /fixtures/search · 3 requests
- search\_json\_fixture · sqli · /fixtures/search-json · 3 requests
- reflected\_markup · html\_reflection · /fixtures/reflect · 1 request
- stored\_note · stored\_xss · /fixtures/notes · 3 requests
- browser\_review · manual · /fixtures/manual-review · 0 requests
- auto\_d7fef361c354f71b · headers · /fixtures/headers · 1 request

## Methodology coverage and gaps

Outcomes describe declared cases and sample evidence only. A passed sample does not verify a whole risk category, operation, role, parameter or application.

OpenAPI operations: 10

- API1:2023 · Broken Object Level Authorization · lead
  - Check every object action, role and ownership state using only owned fixtures.
  - Evidence: http-b191ff4cf5a8ba57a0686eed
- API2:2023 · Broken Authentication · lead
  - Review login, recovery, token lifecycle and session invalidation with owned accounts.
  - Evidence: http-fcb355480acfccf1b42c6e79
- API3:2023 · Broken Object Property Level Authorization · unassessed
  - Compare visible and writable object fields across approved roles and states.
- API4:2023 · Unrestricted Resource Consumption · unassessed
  - Review owner-approved resource limits without load or denial-of-service testing.
- API5:2023 · Broken Function Level Authorization · unassessed
  - Compare sensitive function access across approved low- and high-privilege roles.
- API6:2023 · Unrestricted Access to Sensitive Business Flows · unassessed
  - Document business invariants and controlled state transitions on disposable data.
- API7:2023 · Server Side Request Forgery · unassessed
  - Review URL-fetching sinks with an owner-controlled callback and approved destination.
- API8:2023 · Security Misconfiguration · lead
  - Review applicability and values of headers, CORS, transport and deployment settings.
  - Evidence: http-dd82ce8e906ac63e5a815af3
- API9:2023 · Improper Inventory Management · unassessed
  - Reconcile documented routes and versions with the owner&\#x27;s deployed inventory.
- API10:2023 · Unsafe Consumption of APIs · unassessed
  - Trace third-party data into validation, trust and error-handling boundaries.

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

- 127.0.0.1:33455/tcp · open · nmap-825f15a6fcbc893c90b2c79e

## Network inventory coverage

{&quot;stage\_findings&quot;: {&quot;api\_auto&quot;: 7, &quot;service\_scan&quot;: 0}, &quot;stage\_inputs&quot;: {&quot;api\_auto&quot;: {}, &quot;service\_scan&quot;: {&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 0, &quot;open&quot;: 1, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}}}

## Reviewed inputs

- network/127.0.0.1 · 349abda7aeb60a69d3e892f6ece6bbecbc54c473ce1179079b52a27ae0621154
- fixture-api/openapi.yaml · 92d6ffdf8cfc41533061526c8600b64b36be4a3998a27cdbd1a16491b5f4ad46

## Skipped inputs

- GET fixture-api/fixtures/item1 · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/manual-review · Declared manual review; no automatic request.
- POST fixture-api/fixtures/notes · Handled by an explicit approved fixture case.
- DELETE fixture-api/fixtures/notes/{id} · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/notes/{id} · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/public-leak · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/reflect · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/search · Handled by an explicit approved fixture case.
- POST fixture-api/fixtures/search-json · Handled by an explicit approved fixture case.
- workflow/service\_research · Stage omitted from the approved workflow policy.
- workflow/static · Stage omitted from the approved workflow policy.
- workflow/api\_test · Stage omitted from the approved workflow policy.
- workflow/web\_discover · Stage omitted from the approved workflow policy.
- workflow/web\_check · Stage omitted from the approved workflow policy.
- workflow/web\_import · Stage omitted from the approved workflow policy.

## Coverage notes

- service\_scan: Exact IPv4 and TCP port allowlists; no user-selected NSE or OS fingerprinting requested. Light version detection may invoke Nmap version-category scripts.
- service\_scan: An open port or service banner is inventory, not proof of vulnerability.
- api\_auto: Automatic selection is limited to approved concrete GET paths. Other operations need explicit fixture cases or human review.

## API-ANONYMOUS-ACCESS · dynamic/api/anonymous\_object

**HIGH** · medium confidence · ScopeAudit API

An anonymous request can read the owned fixture.

**Suggested fix** Require authentication before returning an owned object.

**Related ASVS** v5.0.0-8.2.2

**Evidence** http-fcb355480acfccf1b42c6e79 · ScopeAudit API/API-ANONYMOUS-ACCESS

[ASVS-5.0.0-8.2.2 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** manual.review · Inspect the cited source location and apply this rule&\#x27;s remediation: Require authentication before returning an owned object. An owner confirms the reviewed change and records a passing check against this file.

## API-ACCESS · dynamic/api/owned\_object

**HIGH** · medium confidence · ScopeAudit API

The other account can read the owner&\#x27;s fixture.

**Suggested fix** Enforce object ownership on reads.

**Related ASVS** v5.0.0-8.2.2

**Evidence** http-b191ff4cf5a8ba57a0686eed · ScopeAudit API/API-ACCESS

[ASVS-5.0.0-8.2.2 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** api.case.rerun · Rerun the approved two-account object access case after fixing the test service. The owner reads the fixture and the other account receives the declared denial status.

## API-SQLI · dynamic/api/search\_fixture

**HIGH** · medium confidence · ScopeAudit API

Boolean probes changed approved fixture visibility.

**Suggested fix** Bind query parameters.

**Related ASVS** v5.0.0-1.2.4

**Evidence** http-0d0a22e8c82d0c97d07408b8 · ScopeAudit API/API-SQLI

[ASVS-5.0.0-1.2.4 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** api.case.rerun · Rerun the approved fixture search case after parameterizing the query. The baseline and both bounded probes preserve the same fixture visibility.

## API-SQLI · dynamic/api/search\_json\_fixture

**HIGH** · medium confidence · ScopeAudit API

Boolean probes changed approved fixture visibility.

**Suggested fix** Bind query parameters.

**Related ASVS** v5.0.0-1.2.4

**Evidence** http-2ace7115fa9e3bda0885a0a2 · ScopeAudit API/API-SQLI

[ASVS-5.0.0-1.2.4 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** api.case.rerun · Rerun the approved fixture search case after parameterizing the query. The baseline and both bounded probes preserve the same fixture visibility.

## API-STORED-XSS · dynamic/api/stored\_note

**HIGH** · medium confidence · ScopeAudit API

The stored fixture appears as a script element in HTML.

**Suggested fix** Encode stored data for the HTML output context.

**Related ASVS** v5.0.0-1.2.1

**Evidence** http-bd0c7e9c6c7a9ad8eab0fca9 · ScopeAudit API/API-STORED-XSS

[ASVS-5.0.0-1.2.1 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** api.case.rerun · Rerun the approved write, view and cleanup case after fixing HTML output encoding. The stored fixture is HTML encoded in the viewer response and cleanup succeeds.

## API-HTML-REFLECTION · dynamic/api/reflected\_markup

**MEDIUM** · medium confidence · ScopeAudit API

Inert marker appeared as raw HTML markup; review the output context.

**Suggested fix** Encode untrusted text for the HTML output context.

**Related ASVS** v5.0.0-1.2.1

**Evidence** http-9cfe26984fe3be908741dbe8 · ScopeAudit API/API-HTML-REFLECTION

[ASVS-5.0.0-1.2.1 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** manual.review · Inspect the cited source location and apply this rule&\#x27;s remediation: Encode untrusted text for the HTML output context. An owner confirms the reviewed change and records a passing check against this file.

## API-REQUIRED-HEADERS · dynamic/api/auto\_d7fef361c354f71b

**LOW** · medium confidence · ScopeAudit API

Declared response headers are missing.

**Suggested fix** Configure the headers required by this approved test policy.

**Evidence** http-dd82ce8e906ac63e5a815af3 · ScopeAudit API/API-REQUIRED-HEADERS

**Verification** manual.review · Inspect the cited source location and apply this rule&\#x27;s remediation: Configure the headers required by this approved test policy. An owner confirms the reviewed change and records a passing check against this file.

