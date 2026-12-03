# ScopeAudit review

Job **22caa6aa4f444afb** · 0 findings · 1 file

Authorization LOCAL-LOOPBACK-DEMO · Completed 2026-12-02T17:04:44.000191+00:00

## Web and API check results

- web\_8b6615f979916575 · passed · Route observed; check response status and policy applicability. · web-http-170cad27b00f3ced30585e77
  - Observed: {&quot;content\_type&quot;: &quot;text/html&quot;, &quot;missing\_headers&quot;: \[\], &quot;required\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}
- web\_8b6615f979916575\_q · passed · Inert markup was encoded. · web-http-493f4fa7f3f28579ae6868b7
  - Observed: {&quot;encoded\_markup&quot;: true, &quot;html\_content\_type&quot;: true, &quot;parameter&quot;: &quot;q&quot;, &quot;raw\_markup&quot;: false, &quot;response\_status&quot;: 200}
- web\_cd356c92cc960b4d · passed · Route observed; check response status and policy applicability. · web-http-300e415f52e17c08ebf8db2f
  - Observed: {&quot;content\_type&quot;: &quot;application/json&quot;, &quot;missing\_headers&quot;: \[\], &quot;required\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}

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

