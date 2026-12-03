# ScopeAudit review

Job **aedfc694e88448cd** · 0 findings · 3 inputs

Authorization LOCAL-HUNT-DEMO · Completed 2026-12-03T09:24:20+00:00

## Approved workflow

Exact target: 127.0.0.1

- service\_scan · Nmap · completed · job b827a0f6a6a74ce8 · 0 findings
- web\_discover · ScopeAudit link discovery · completed · job ebedf712d5d14cc9 · 0 findings
- web\_check · ScopeAudit web · completed · job c58205fa65264cc4 · 0 findings

## Scoped link discovery

Only declared seed paths were fetched. Linked routes were treated as data.

- Approved: 127.0.0.1/demo/reflect · query names q · from /demo/start
- Approved: 127.0.0.1/demo/start · query names none · from /demo/start
- Needs path approval: 127.0.0.1/demo/needs-approval

## Web and API check results

- discover\_9e09daf9ec6c876a · passed · Approved seed fetched; links treated as data. · web-discovery-b203cb24e6a69aa663e4d5b9
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;links\_seen&quot;: 3, &quot;links\_truncated&quot;: false, &quot;response\_status&quot;: 200}
- web\_e036b05529d4d731 · passed · Route observed; check response status and policy applicability. · web-http-564949309ce16d66d2fa073f
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;missing\_headers&quot;: \[\], &quot;required\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}
- web\_e036b05529d4d731\_q · passed · Inert markup was encoded. · web-http-13f56ee803783bf5ba346af4
  - Observed: {&quot;encoded\_markup&quot;: true, &quot;html\_content\_type&quot;: true, &quot;parameter&quot;: &quot;q&quot;, &quot;raw\_markup&quot;: false, &quot;response\_status&quot;: 200}
- web\_f7084b79cce600cd · passed · Route observed; check response status and policy applicability. · web-http-64bc2a3eecf5cfdc8bf852c8
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;missing\_headers&quot;: \[\], &quot;required\_headers&quot;: \[&quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}

## Approved live web review

Requests: 3 / 3 · Minimum interval: 500 ms

- 127.0.0.1/demo/reflect · 2 planned requests
- 127.0.0.1/demo/start · 1 planned request

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

- 127.0.0.1:45383/tcp · open · nmap-b84673b1017f7bb621815112

## Network inventory coverage

{&quot;stage\_findings&quot;: {&quot;service\_scan&quot;: 0, &quot;web\_check&quot;: 0, &quot;web\_discover&quot;: 0}, &quot;stage\_inputs&quot;: {&quot;service\_scan&quot;: {&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 0, &quot;open&quot;: 1, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}, &quot;web\_check&quot;: {&quot;accepted&quot;: 2, &quot;duplicate&quot;: 0, &quot;invalid&quot;: 0, &quot;out\_of\_scope&quot;: 0}, &quot;web\_discover&quot;: {&quot;approved&quot;: 1, &quot;invalid&quot;: 0, &quot;needs\_approval&quot;: 1, &quot;other\_origin&quot;: 1, &quot;out\_of\_scope&quot;: 0, &quot;selected\_unique\_urls&quot;: 2, &quot;sensitive\_parameters\_omitted&quot;: 1}}}

## Reviewed inputs

- network/127.0.0.1 · ed49639aba1a5d2caf2ec14608833fa212f6c2804400cabd9fe4ccb9bb0a666e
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

