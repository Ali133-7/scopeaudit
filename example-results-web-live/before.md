# ScopeAudit review

Job **99d4a81e6aaa4d3e** · 3 findings · 1 file

Authorization LOCAL-LOOPBACK-DEMO · Completed 2026-12-02T17:04:40.490558+00:00

## Web and API check results

- web\_8b6615f979916575 · failed · Declared header names missing. · web-http-6f2604d85f46f7ee4f4f6d6e
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;missing\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;required\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}
- web\_8b6615f979916575\_q · failed · Inert markup appeared raw in HTML; inspect browser context. · web-http-7204a39caa0728adb14d920c
  - Observed: {&quot;encoded\_markup&quot;: false, &quot;html\_content\_type&quot;: true, &quot;parameter&quot;: &quot;q&quot;, &quot;raw\_markup&quot;: true, &quot;response\_status&quot;: 200}
- web\_cd356c92cc960b4d · failed · Declared header names missing. · web-http-fac4607020526a8f82e7453e
  - Observed: {&quot;content\_type&quot;: &quot;application/json&quot;, &quot;missing\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;required\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}

## Approved live web review

Requests: 3 / 3 · Minimum interval: 500 ms

- 127.0.0.1/fixtures/reflect · 2 planned requests
- 127.0.0.1/fixtures/headers · 1 planned request

## URL inventory coverage

{&quot;accepted&quot;: 2, &quot;duplicate&quot;: 0, &quot;invalid&quot;: 0, &quot;out\_of\_scope&quot;: 1}

## Reviewed input

- web-live/approved URL list · e0f5b58c8757c1f08cb6708e91703b6e5b16dc0b5286531dc53e473c7a946d6f

## Skipped routes or parameters

- web-live/127.0.0.1/fixtures/reflect · Sensitive query parameter excluded from reflection review.

## Coverage notes

- Findings are leads on approved read-only requests; browser and business context require review.

## WEB-HTML-REFLECTION · web-live/127.0.0.1/fixtures/reflect

**MEDIUM** · low confidence · ScopeAudit web

Inert markup appeared raw in the approved HTML response; this is an injection lead.

**Suggested fix** Apply context-aware output encoding and confirm behavior in an approved browser.

**Evidence ID** q

**Related ASVS** v5.0.0-1.2.1

**Evidence** web-http-7204a39caa0728adb14d920c · ScopeAudit web/WEB-HTML-REFLECTION

[ASVS-5.0.0-1.2.1 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** manual.web.review · Inspect the browser output context and encoding, then rerun the approved inert web-check marker. The same query name no longer reflects raw markup; an owner reviews browser safety.

## WEB-MISSING-HEADERS · web-live/127.0.0.1/fixtures/headers

**LOW** · low confidence · ScopeAudit web

Declared security header names missing: referrer-policy, x-content-type-options.

**Suggested fix** Configure applicable response headers and verify their values for this route.

**Evidence** web-http-fac4607020526a8f82e7453e · ScopeAudit web/WEB-MISSING-HEADERS

**Verification** manual.web.review · Confirm the header applies to this response, inspect its value, then rerun the approved web-check GET. The applicable header has a correct value and the same route&\#x27;s header check passes.

## WEB-MISSING-HEADERS · web-live/127.0.0.1/fixtures/reflect

**LOW** · low confidence · ScopeAudit web

Declared security header names missing: referrer-policy, x-content-type-options.

**Suggested fix** Configure applicable response headers and verify their values for this route.

**Evidence** web-http-6f2604d85f46f7ee4f4f6d6e · ScopeAudit web/WEB-MISSING-HEADERS

**Verification** manual.web.review · Confirm the header applies to this response, inspect its value, then rerun the approved web-check GET. The applicable header has a correct value and the same route&\#x27;s header check passes.

