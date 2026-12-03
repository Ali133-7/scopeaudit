# ScopeAudit review

Job **b641a697a5804969** · 3 findings · 0 files

Authorization LOCAL-API-FIXTURE · Completed 2026-12-01T17:37:58.502005+00:00

## API test results

- object · failed · The other account can read the owner&\#x27;s fixture. · http-507d63d542ea6955c3c91621
  - Observed: {&quot;other\_fixture\_visible&quot;: true, &quot;other\_status&quot;: 200, &quot;owner\_fixture\_visible&quot;: true, &quot;owner\_status&quot;: 200}
- search · failed · Boolean probes changed approved fixture visibility. · http-cf03a9a7044e2ade49c4211b
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, false\], &quot;statuses&quot;: \[200, 200, 200\]}
- note · failed · The stored fixture appears as a script element in HTML. · http-955415840d58eecee8d2be84
  - Observed: {&quot;cleanup\_status&quot;: 204, &quot;create\_status&quot;: 201, &quot;html\_encoded&quot;: false, &quot;raw\_script\_element&quot;: true, &quot;view\_status&quot;: 200}

## API-STORED-XSS · dynamic/api/note

**HIGH** · medium confidence · ScopeAudit API

The stored fixture appears as a script element in HTML.

**Suggested fix** Encode stored data for the HTML output context.

**Related ASVS** v5.0.0-1.2.1

**Evidence** http-955415840d58eecee8d2be84 · ScopeAudit API/API-STORED-XSS

[ASVS-5.0.0-1.2.1 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** api.case.rerun · Rerun the approved write, view and cleanup case after fixing HTML output encoding. The stored fixture is HTML encoded in the viewer response and cleanup succeeds.

## API-ACCESS · dynamic/api/object

**HIGH** · medium confidence · ScopeAudit API

The other account can read the owner&\#x27;s fixture.

**Suggested fix** Enforce object ownership on reads.

**Related ASVS** v5.0.0-8.2.2

**Evidence** http-507d63d542ea6955c3c91621 · ScopeAudit API/API-ACCESS

[ASVS-5.0.0-8.2.2 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** api.case.rerun · Rerun the approved two-account object access case after fixing the test service. The owner reads the fixture and the other account receives the declared denial status.

## API-SQLI · dynamic/api/search

**HIGH** · medium confidence · ScopeAudit API

Boolean probes changed approved fixture visibility.

**Suggested fix** Bind query parameters.

**Related ASVS** v5.0.0-1.2.4

**Evidence** http-cf03a9a7044e2ade49c4211b · ScopeAudit API/API-SQLI

[ASVS-5.0.0-1.2.4 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** api.case.rerun · Rerun the approved fixture search case after parameterizing the query. The baseline and both bounded probes preserve the same fixture visibility.

