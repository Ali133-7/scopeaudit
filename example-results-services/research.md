# ScopeAudit review

Job **c230ce5aa0bb46c1** · 20 findings · 1 target

Authorization LOCAL-SERVICE-DEMO · Completed 2026-12-03T07:55:45.546669+00:00

## TCP service inventory

Open services and version strings are observations, not confirmed vulnerabilities.

**Synthetic fixture input:** service versions below were not observed on a live target.

- 127.0.0.1:42505/tcp · open · http · Apache httpd 2.4.49 · nmap-10ec190caa18ed6b12a95ef0
  - CPE: cpe:/a:apache:http\_server:2.4.49

## Suggested next checks

- 127.0.0.1/tcp/42505 · public\_advisory · opt\_in · A versioned CPE permits an explicit public NVD candidate lookup.
- 127.0.0.1/tcp/42505 · web\_review · needs\_web\_scope · A separate exact web\_live policy and URL list are required before web-check.

## Network inventory coverage

{&quot;network\_port\_states&quot;: {&quot;closed&quot;: 0, &quot;filtered&quot;: 0, &quot;open&quot;: 1, &quot;open\|filtered&quot;: 0, &quot;unknown&quot;: 0}, &quot;nvd\_candidates&quot;: 20, &quot;nvd\_cpes&quot;: 1}

## Reviewed input

- network/operator-supplied Nmap XML · 6b9368f18865bbeb05fbb6137d6529e6a6f3a10740a5ec55514dbb3301f0a983

## Coverage notes

- Imported Nmap XML is untrusted data; execution flags and NSE output were ignored.
- Synthetic fixture input: the reported version was not observed on a live service.
- An open port or service banner is inventory, not proof of vulnerability.
- CPE matches are candidates only; confirm Nmap fingerprint, vendor build, backports and advisory conditions.
- Synthetic Nmap input: NVD candidates demonstrate the workflow and are not live target findings.
- NVD result list truncated for one CPE; review the official query.

## NVD-CVE-2006-20001 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-2f8686065f0d28ae6ba68795 · NVD/CVE-2006-20001
  - Observed: {&quot;cvss\_score&quot;: 7.5, &quot;published&quot;: &quot;2023-01-17T20:15:11.177&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2006-20001 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2006-20001)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2021-41524 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-431e0c1cdf72971e2bf85974 · NVD/CVE-2021-41524
  - Observed: {&quot;cvss\_score&quot;: 7.5, &quot;published&quot;: &quot;2021-10-05T09:15:07.427&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2021-41524 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2021-41524)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2021-41773 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-19df99abac85ca1991303e4e · NVD/CVE-2021-41773
  - Observed: {&quot;cvss\_score&quot;: 9.8, &quot;published&quot;: &quot;2021-10-05T09:15:07.593&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2021-41773 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2021-41773)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2021-42013 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-ad957e607567c014cd23b71c · NVD/CVE-2021-42013
  - Observed: {&quot;cvss\_score&quot;: 9.8, &quot;published&quot;: &quot;2021-10-07T16:15:09.270&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2021-42013 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2021-42013)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2021-44224 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-013820d2b1bf0adec5ff481f · NVD/CVE-2021-44224
  - Observed: {&quot;cvss\_score&quot;: 8.2, &quot;published&quot;: &quot;2021-12-20T12:15:07.393&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2021-44224 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2021-44224)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2021-44790 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-cfa7c70465052496578d4a4c · NVD/CVE-2021-44790
  - Observed: {&quot;cvss\_score&quot;: 9.8, &quot;published&quot;: &quot;2021-12-20T12:15:07.440&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2021-44790 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2021-44790)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-22719 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-57e39f26f0d5b8f4600a049a · NVD/CVE-2022-22719
  - Observed: {&quot;cvss\_score&quot;: 7.5, &quot;published&quot;: &quot;2022-03-14T11:15:09.023&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-22719 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-22719)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-22720 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-a3c6fb24e869f5eab035aeda · NVD/CVE-2022-22720
  - Observed: {&quot;cvss\_score&quot;: 9.8, &quot;published&quot;: &quot;2022-03-14T11:15:09.083&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-22720 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-22720)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-22721 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-191284cd2a0ec824c1485bd9 · NVD/CVE-2022-22721
  - Observed: {&quot;cvss\_score&quot;: 9.1, &quot;published&quot;: &quot;2022-03-14T11:15:09.133&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-22721 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-22721)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-23943 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-281e1ded490ee411de57e09b · NVD/CVE-2022-23943
  - Observed: {&quot;cvss\_score&quot;: 9.8, &quot;published&quot;: &quot;2022-03-14T11:15:09.187&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-23943 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-23943)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-26377 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-99c86da021064f9179d4c298 · NVD/CVE-2022-26377
  - Observed: {&quot;cvss\_score&quot;: 7.5, &quot;published&quot;: &quot;2022-06-09T17:15:09.077&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-26377 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-26377)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-28330 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-e7956928dea26cbb1f294e84 · NVD/CVE-2022-28330
  - Observed: {&quot;cvss\_score&quot;: 5.3, &quot;published&quot;: &quot;2022-06-09T17:15:09.133&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-28330 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-28330)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-28614 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-cd45919663a0dc77d2852412 · NVD/CVE-2022-28614
  - Observed: {&quot;cvss\_score&quot;: 5.3, &quot;published&quot;: &quot;2022-06-09T17:15:09.180&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-28614 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-28614)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-28615 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-a4770295c339f3468d100ee0 · NVD/CVE-2022-28615
  - Observed: {&quot;cvss\_score&quot;: 9.1, &quot;published&quot;: &quot;2022-06-09T17:15:09.230&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-28615 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-28615)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-29404 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-a03fb2b3c204a81d582c9162 · NVD/CVE-2022-29404
  - Observed: {&quot;cvss\_score&quot;: 7.5, &quot;published&quot;: &quot;2022-06-09T17:15:09.283&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-29404 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-29404)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-30556 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-6253f39d05905a02666d60e9 · NVD/CVE-2022-30556
  - Observed: {&quot;cvss\_score&quot;: 7.5, &quot;published&quot;: &quot;2022-06-09T17:15:09.867&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-30556 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-30556)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-31813 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-a66f6de386ea1dbc1ce8d195 · NVD/CVE-2022-31813
  - Observed: {&quot;cvss\_score&quot;: 9.8, &quot;published&quot;: &quot;2022-06-09T17:15:09.977&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-31813 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-31813)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-36760 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-15dbbf1f0cc86db94704b883 · NVD/CVE-2022-36760
  - Observed: {&quot;cvss\_score&quot;: 9.0, &quot;published&quot;: &quot;2023-01-17T20:15:11.580&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-36760 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-36760)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2022-37436 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-899e02866943fdbe1fe0a9c4 · NVD/CVE-2022-37436
  - Observed: {&quot;cvss\_score&quot;: 5.3, &quot;published&quot;: &quot;2023-01-17T20:15:11.670&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2022-37436 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2022-37436)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

## NVD-CVE-2023-25690 · network/127.0.0.1/tcp/42505

**INFO** · low confidence · Nmap, NVD

NVD returned this CVE for the versioned service CPE; actual build and applicability are unconfirmed.

**Suggested fix** Confirm the installed build and vendor advisory, then patch or remove exposure if affected.

**Evidence ID** cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*

**Evidence** nmap-10ec190caa18ed6b12a95ef0 · Nmap/SERVICE-VERSION
  - Observed: {&quot;cpe&quot;: &quot;cpe:2.3:a:apache:http\_server:2.4.49:\*:\*:\*:\*:\*:\*:\*&quot;, &quot;product&quot;: &quot;Apache httpd&quot;, &quot;service&quot;: &quot;http&quot;, &quot;version&quot;: &quot;2.4.49&quot;}

**Evidence** nvd-876e5d4315e454089faa7628 · NVD/CVE-2023-25690
  - Observed: {&quot;cvss\_score&quot;: 9.8, &quot;published&quot;: &quot;2023-03-07T16:15:09.477&quot;, &quot;retrieved&quot;: &quot;2026-12-03T07:55:45.520742+00:00&quot;}

[CVE-2023-25690 · NVD CPE candidate](https://nvd.nist.gov/vuln/detail/CVE-2023-25690)

**Verification** manual.service.review · Confirm the installed build, package backports and vendor advisory for this exact service. An owner documents the affected build and a fixed version, or records why this CVE does not apply.

