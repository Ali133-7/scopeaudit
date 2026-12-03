# ScopeAudit review

Job **4cd559f090db4363** · 0 findings · 1 target

Authorization LOCAL-SERVICE-DEMO · Completed 2026-12-03T07:55:34.590601+00:00

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

**Synthetic fixture input:** service versions below were not observed on a live target.

- 127.0.0.1:42505/tcp · open · http · Apache httpd 2.4.49 · nmap-10ec190caa18ed6b12a95ef0
  - CPE: cpe:/a:apache:http\_server:2.4.49

## Suggested next checks

- 127.0.0.1/tcp/42505 · public\_advisory · opt\_in · A versioned CPE permits an explicit public NVD candidate lookup.
- 127.0.0.1/tcp/42505 · web\_review · needs\_web\_scope · A separate exact web\_live policy and URL list are required before web-check.

## Network inventory coverage

{&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 0, &quot;open&quot;: 1, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}}

## Reviewed input

- network/operator-supplied Nmap XML · 6b9368f18865bbeb05fbb6137d6529e6a6f3a10740a5ec55514dbb3301f0a983

## Coverage notes

- Imported Nmap XML is untrusted data; execution flags and NSE output were ignored.
- Synthetic fixture input: the reported version was not observed on a live service.
- An open port or service banner is inventory, not proof of vulnerability.

