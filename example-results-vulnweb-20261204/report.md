# ScopeAudit review

Job **cbf44facf207487e** · 0 findings · 1 target

Authorization https://www.acunetix.com/blog/web-security-zone/how-to-verify-a-cross-site-scripting-vulnerability/ · Completed 2026-12-03T22:10:20.515073+00:00

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

- 44.228.249.3:80/tcp · filtered · http · nmap-cea1be66657bace2ad557e06
- 44.228.249.3:443/tcp · filtered · https · nmap-c6bd47d1ad7053a69eb36eeb

## Network inventory coverage

{&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 2, &quot;open&quot;: 0, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}

## Scanned targets

- network/44.228.249.3 · a6deff4f6f3b2a3163cb0cd75d50c4b79c1efa69b32460ac685e2b8114c45a30

## Coverage notes

- Exact IPv4 and TCP port allowlists; no user-selected NSE or OS fingerprinting requested. Light version detection may invoke Nmap version-category scripts.
- An open port or service banner is inventory, not proof of vulnerability.
