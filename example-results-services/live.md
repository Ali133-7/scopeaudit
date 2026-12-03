# ScopeAudit review

Job **21bd373e01d34dee** · 0 findings · 1 target

Authorization LOCAL-SERVICE-DEMO · Completed 2026-12-03T07:55:32.244820+00:00

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

- 127.0.0.1:42505/tcp · open · http · BaseHTTPServer 0.6 · nmap-522a6a3ba65c8980c01dab6a
  - CPE: cpe:/a:python:python:3.12.3

## Suggested next checks

- 127.0.0.1/tcp/42505 · public\_advisory · opt\_in · A versioned CPE permits an explicit public NVD candidate lookup.
- 127.0.0.1/tcp/42505 · web\_review · needs\_web\_scope · A separate exact web\_live policy and URL list are required before web-check.

## Network inventory coverage

{&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 0, &quot;open&quot;: 1, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}

## Scanned targets

- network/127.0.0.1 · 98ca8abce81b5aa9de3f5119125a0574e3bd8a8ff808d9d8fa09ba06bc86f320

## Coverage notes

- Exact IPv4 and TCP port allowlists; no user-selected NSE or OS fingerprinting requested. Light version detection may invoke Nmap version-category scripts.
- An open port or service banner is inventory, not proof of vulnerability.

