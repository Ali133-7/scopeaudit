# ScopeAudit review

Job **0356f494f28a4a83** · 5 findings · 0 files

Authorization LOCAL-LOOPBACK-API-DEMO · Completed 2026-12-02T07:47:57.461820+00:00

## API test results

- owned\_object · failed · The other account can read the owner&\#x27;s fixture. · http-b191ff4cf5a8ba57a0686eed
  - Observed: {&quot;other\_fixture\_visible&quot;: true, &quot;other\_status&quot;: 200, &quot;owner\_fixture\_visible&quot;: true, &quot;owner\_status&quot;: 200}
- search\_fixture · failed · Boolean probes changed approved fixture visibility. · http-0d0a22e8c82d0c97d07408b8
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, false\], &quot;location&quot;: &quot;query&quot;, &quot;statuses&quot;: \[200, 200, 200\]}
- search\_json\_fixture · failed · Boolean probes changed approved fixture visibility. · http-2ace7115fa9e3bda0885a0a2
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, false\], &quot;location&quot;: &quot;json&quot;, &quot;statuses&quot;: \[200, 200, 200\]}
- reflected\_markup · failed · Inert marker appeared as raw HTML markup; review the output context. · http-9cfe26984fe3be908741dbe8
  - Observed: {&quot;encoded\_markup&quot;: false, &quot;html\_content\_type&quot;: true, &quot;raw\_markup&quot;: true, &quot;response\_status&quot;: 200}
- stored\_note · failed · The stored fixture appears as a script element in HTML. · http-bd0c7e9c6c7a9ad8eab0fca9
  - Observed: {&quot;cleanup\_status&quot;: 204, &quot;create\_status&quot;: 201, &quot;html\_encoded&quot;: false, &quot;raw\_script\_element&quot;: true, &quot;view\_status&quot;: 200}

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

