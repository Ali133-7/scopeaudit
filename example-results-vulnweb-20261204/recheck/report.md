# ScopeAudit review

Job **84bc9f61b82f49b0** · 0 findings · 1 target

Authorization https://www.acunetix.com/blog/web-security-zone/how-to-verify-a-cross-site-scripting-vulnerability/ · Completed 2026-12-03T22:24:56.444338+00:00

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

- 44.228.249.3:80/tcp · filtered · http · nmap-198a95c093886cbf8f22f81d
- 44.228.249.3:443/tcp · filtered · https · nmap-39b57847a7a630a29bdd0117

## Network inventory coverage

{&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 2, &quot;open&quot;: 0, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}

## Scanned targets

- network/44.228.249.3 · 3c705a14690ed04a0f8e60b634bbe6df1fd4803fb5a395a956c80f48bee22ca8

## Coverage notes

- Exact IPv4 and TCP port allowlists; no user-selected NSE or OS fingerprinting requested. Light version detection may invoke Nmap version-category scripts.
- An open port or service banner is inventory, not proof of vulnerability.
