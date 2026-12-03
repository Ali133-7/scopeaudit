# ScopeAudit review

Job **ac8203d515de4d43** · 3 findings · 3 inputs

Authorization LOCAL-HUNT-DEMO · Completed 2026-12-03T09:24:16+00:00

## Approved workflow

Exact target: 127.0.0.1

- service\_scan · Nmap · completed · job 802cd68e81e14b4e · 0 findings
- web\_discover · ScopeAudit link discovery · completed · job 1d3ecf8fc39340a0 · 0 findings
- web\_check · ScopeAudit web · completed · job de7d54d615d9476d · 3 findings

## Scoped link discovery

Only declared seed paths were fetched. Linked routes were treated as data.

- Approved: 127.0.0.1/demo/reflect · query names q · from /demo/start
- Approved: 127.0.0.1/demo/start · query names none · from /demo/start
- Needs path approval: 127.0.0.1/demo/needs-approval

## Web and API check results

- discover\_9e09daf9ec6c876a · passed · Approved seed fetched; links treated as data. · web-discovery-b203cb24e6a69aa663e4d5b9
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;links\_seen&quot;: 3, &quot;links\_truncated&quot;: false, &quot;response\_status&quot;: 200}
- web\_e036b05529d4d731 · failed · Declared header names missing. · web-http-c3f053d9924e01de528a9654
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;missing\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;required\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}
- web\_e036b05529d4d731\_q · failed · Inert markup appeared raw in HTML; inspect browser context. · web-http-0322f73ae8a256a42cf4e108
  - Observed: {&quot;encoded\_markup&quot;: false, &quot;html\_content\_type&quot;: true, &quot;parameter&quot;: &quot;q&quot;, &quot;raw\_markup&quot;: true, &quot;response\_status&quot;: 200}
- web\_f7084b79cce600cd · failed · Declared header names missing. · web-http-a91e6d945d2bd7c1952a0539
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;missing\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;required\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}

## Approved live web review

Requests: 3 / 3 · Minimum interval: 500 ms

- 127.0.0.1/demo/reflect · 2 planned requests
- 127.0.0.1/demo/start · 1 planned request

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

- 127.0.0.1:45383/tcp · open · nmap-26639298be4474c0ce3b7fb0

## Network inventory coverage

{&quot;stage\_findings&quot;: {&quot;service\_scan&quot;: 0, &quot;web\_check&quot;: 3, &quot;web\_discover&quot;: 0}, &quot;stage\_inputs&quot;: {&quot;service\_scan&quot;: {&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 0, &quot;open&quot;: 1, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}, &quot;web\_check&quot;: {&quot;accepted&quot;: 2, &quot;duplicate&quot;: 0, &quot;invalid&quot;: 0, &quot;out\_of\_scope&quot;: 0}, &quot;web\_discover&quot;: {&quot;approved&quot;: 1, &quot;invalid&quot;: 0, &quot;needs\_approval&quot;: 1, &quot;other\_origin&quot;: 1, &quot;out\_of\_scope&quot;: 0, &quot;selected\_unique\_urls&quot;: 2, &quot;sensitive\_parameters\_omitted&quot;: 1}}}

## Reviewed inputs

- network/127.0.0.1 · adf73e6cc7c00a5113bb592f4a47f26eaa6c75ffd780317334bda3f715f3788d
- web-discovery/demo/start · 537578ef9dd4773f49e6a73e9f27bd78d586184e088c9e0c9d5e2d9125bf6ca6
- web-live/approved URL list · dfb26d304ab2c448917de1a3b0741c0d7e29593f98dcbeb4f742793ff18283cf

## Skipped inputs

- web-discovery/127.0.0.1/demo/needs-approval · Linked route needs an exact live path approval before HTTP checks.
- web-discovery/links/other\_origin · 1 link\(s\) excluded: other origin.
- workflow/service\_research · Stage omitted from the approved workflow policy.
- workflow/static · Stage omitted from the approved workflow policy.
- workflow/api\_test · Stage omitted from the approved workflow policy.
- workflow/web\_import · Stage omitted from the approved workflow policy.

## Coverage notes

- service\_scan: Exact IPv4 and TCP port allowlists; no user-selected NSE or OS fingerprinting requested. Light version detection may invoke Nmap version-category scripts.
- service\_scan: An open port or service banner is inventory, not proof of vulnerability.
- web\_discover: Only exact seeds were fetched; links outside exact live approval were not requested.
- web\_discover: Query values and raw response bodies were discarded.
- web\_check: Findings are leads on approved read-only requests; browser and business context require review.

## WEB-HTML-REFLECTION · web-live/127.0.0.1/demo/reflect

**MEDIUM** · low confidence · ScopeAudit web

Inert markup appeared raw in the approved HTML response; this is an injection lead.

**Suggested fix** Apply context-aware output encoding and confirm behavior in an approved browser.

**Evidence ID** q

**Related ASVS** v5.0.0-1.2.1

**Evidence** web-http-0322f73ae8a256a42cf4e108 · ScopeAudit web/WEB-HTML-REFLECTION

[ASVS-5.0.0-1.2.1 · OWASP ASVS 5.0.0 mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** manual.web.review · Inspect the browser output context and encoding, then rerun the approved inert web-check marker. The same query name no longer reflects raw markup; an owner reviews browser safety.

## WEB-MISSING-HEADERS · web-live/127.0.0.1/demo/reflect

**LOW** · low confidence · ScopeAudit web

Declared security header names missing: x-content-type-options.

**Suggested fix** Configure applicable response headers and verify their values for this route.

**Evidence** web-http-c3f053d9924e01de528a9654 · ScopeAudit web/WEB-MISSING-HEADERS

**Verification** manual.web.review · Confirm the header applies to this response, inspect its value, then rerun the approved web-check GET. The applicable header has a correct value and the same route&\#x27;s header check passes.

## WEB-MISSING-HEADERS · web-live/127.0.0.1/demo/start

**LOW** · low confidence · ScopeAudit web

Declared security header names missing: x-content-type-options.

**Suggested fix** Configure applicable response headers and verify their values for this route.

**Evidence** web-http-a91e6d945d2bd7c1952a0539 · ScopeAudit web/WEB-MISSING-HEADERS

**Verification** manual.web.review · Confirm the header applies to this response, inspect its value, then rerun the approved web-check GET. The applicable header has a correct value and the same route&\#x27;s header check passes.

