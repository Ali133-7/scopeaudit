# ScopeAudit review

Job **de1d0cb1e5764ab8** · 3 findings · 3 targets

Authorization LOCAL-WORKFLOW-DEMO · Completed 2026-12-03T08:35:58+00:00

## Approved workflow

Exact target: 127.0.0.1

- service\_scan · Nmap · completed · job f4509df99f4f4d12 · 0 findings
- static · ScopeAudit static scanners · completed · job b51004970b10494d · 1 findings
- web\_check · ScopeAudit web · completed · job fc23cbcde3ca442e · 2 findings

## Web and API check results

- web\_f5dd5a00b20d0348 · failed · Declared header names missing. · web-http-b08b43a8919707b1ddacde28
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;missing\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;required\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}
- web\_f5dd5a00b20d0348\_q · failed · Inert markup appeared raw in HTML; inspect browser context. · web-http-850c6514d2f3efcae2b63628
  - Observed: {&quot;encoded\_markup&quot;: false, &quot;html\_content\_type&quot;: true, &quot;parameter&quot;: &quot;q&quot;, &quot;raw\_markup&quot;: true, &quot;response\_status&quot;: 200}

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

- 127.0.0.1:36145/tcp · open · nmap-6925036400cf2b19e8e40915

## Network inventory coverage

{&quot;stage\_findings&quot;: {&quot;service\_scan&quot;: 0, &quot;static&quot;: 1, &quot;web\_check&quot;: 2}, &quot;stage\_inputs&quot;: {&quot;service\_scan&quot;: {&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 0, &quot;open&quot;: 1, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}, &quot;static&quot;: {}, &quot;web\_check&quot;: {&quot;accepted&quot;: 1, &quot;duplicate&quot;: 0, &quot;invalid&quot;: 0, &quot;out\_of\_scope&quot;: 1}}}

## Scanned targets

- network/127.0.0.1 · 03041201dc75197f1bce7050b1a21dcdc45f36cf056fc12a01e51e753983bee2
- sample/client.py · 2e191dc2a056aae96be11f3dde83556982078c6e103dc11309ffe89e4a81409c
- web-live/approved URL list · 6015487bf3b88df553aef0c5842fc5ed7502ef6feb6e6f889bb9ce5b0d5d165e

## Skipped service records

- workflow/approved URL list/out\_of\_scope · 1 input URL\(s\) excluded: out of scope.
- workflow/service\_research · Stage omitted from the approved workflow policy.
- workflow/api\_test · Stage omitted from the approved workflow policy.
- workflow/web\_import · Stage omitted from the approved workflow policy.

## Coverage notes

- service\_scan: Exact IPv4 and TCP port allowlists; no user-selected NSE or OS fingerprinting requested. Light version detection may invoke Nmap version-category scripts.
- service\_scan: An open port or service banner is inventory, not proof of vulnerability.
- web\_check: Findings are leads on approved read-only requests; browser and business context require review.

## B501 · sample/client.py:2

**HIGH** · high confidence · Bandit

A request explicitly disables certificate verification.

**Suggested fix** Enable certificate verification and configure a trusted CA bundle.

**Related ASVS** v5.0.0-12.3.2

**Evidence** ev-10890d9203b4b07b751a88f37669193e · Bandit/B501

[ASVS-5.0.0-12.3.2 · ASVS mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** python.requests.tls · Rescan and inspect the same Requests call in the fixed AST. A unique matching call uses certificate verification with a statically supported setting.

## WEB-HTML-REFLECTION · web-live/127.0.0.1/fixtures/reflect

**MEDIUM** · low confidence · ScopeAudit web

Inert markup appeared raw in the approved HTML response; this is an injection lead.

**Suggested fix** Apply context-aware output encoding and confirm behavior in an approved browser.

**Evidence ID** q

**Related ASVS** v5.0.0-1.2.1

**Evidence** web-http-850c6514d2f3efcae2b63628 · ScopeAudit web/WEB-HTML-REFLECTION

[ASVS-5.0.0-1.2.1 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** manual.web.review · Inspect the browser output context and encoding, then rerun the approved inert web-check marker. The same query name no longer reflects raw markup; an owner reviews browser safety.

## WEB-MISSING-HEADERS · web-live/127.0.0.1/fixtures/reflect

**LOW** · low confidence · ScopeAudit web

Declared security header names missing: x-content-type-options.

**Suggested fix** Configure applicable response headers and verify their values for this route.

**Evidence** web-http-b08b43a8919707b1ddacde28 · ScopeAudit web/WEB-MISSING-HEADERS

**Verification** manual.web.review · Confirm the header applies to this response, inspect its value, then rerun the approved web-check GET. The applicable header has a correct value and the same route&\#x27;s header check passes.

