# ScopeAudit review

Job **135cb5eda9b14abd** · 0 findings · 1 file

Authorization LOCAL-AUTO-LOOPBACK-DEMO · Completed 2026-12-02T16:29:35.785342+00:00

## API test results

- owned\_object · passed · The owner reads the fixture and the other account is denied. · http-e03b212678a8d3ce5485be59
  - Observed: {&quot;other\_fixture\_visible&quot;: false, &quot;other\_status&quot;: 403, &quot;owner\_fixture\_visible&quot;: true, &quot;owner\_status&quot;: 200}
- anonymous\_object · passed · Owner reads the fixture and the anonymous request is denied. · http-99c4430ddfee3732982421ce
  - Observed: {&quot;anonymous\_fixture\_visible&quot;: false, &quot;anonymous\_status&quot;: 401, &quot;owner\_fixture\_visible&quot;: true, &quot;owner\_status&quot;: 200}
- search\_fixture · passed · All probes returned the same fixture visibility. · http-d16f44a1d9931fd2b5afa77a
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, true\], &quot;location&quot;: &quot;query&quot;, &quot;statuses&quot;: \[200, 200, 200\]}
- search\_json\_fixture · passed · All probes returned the same fixture visibility. · http-66e50f718fee0e381ca5b46f
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, true\], &quot;location&quot;: &quot;json&quot;, &quot;statuses&quot;: \[200, 200, 200\]}
- reflected\_markup · passed · Inert marker was HTML encoded in the response. · http-b05c3dd2f18189fcae09b228
  - Observed: {&quot;encoded\_markup&quot;: true, &quot;html\_content\_type&quot;: true, &quot;raw\_markup&quot;: false, &quot;response\_status&quot;: 200}
- stored\_note · passed · The stored fixture is HTML encoded. · http-eb9a2c3ef075786737885a0d
  - Observed: {&quot;cleanup\_status&quot;: 204, &quot;create\_status&quot;: 201, &quot;html\_encoded&quot;: true, &quot;raw\_script\_element&quot;: false, &quot;view\_status&quot;: 200}
- browser\_review · needs\_review · This category requires application-specific human evidence.
  - Observed: {&quot;category&quot;: &quot;dom\_xss&quot;, &quot;method&quot;: &quot;GET&quot;, &quot;path&quot;: &quot;/fixtures/manual-review&quot;, &quot;review\_step&quot;: &quot;Trace a controlled marker from a browser input to DOM sinks in an isolated test browser.&quot;, &quot;success\_criterion&quot;: &quot;Record the sink and browser result without exposing another user&\#x27;s data.&quot;}
- auto\_d7fef361c354f71b · passed · Declared response headers are present. · http-6aa7c9478034b33da5a4d6ed
  - Observed: {&quot;missing\_headers&quot;: \[\], &quot;required\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}

## Autonomous selection

Approved requests: 15 / 15 · Minimum interval: 200 ms

- owned\_object · access · /fixtures/item1 · 2 requests
- anonymous\_object · anonymous\_access · /fixtures/public-leak · 2 requests
- search\_fixture · sqli · /fixtures/search · 3 requests
- search\_json\_fixture · sqli · /fixtures/search-json · 3 requests
- reflected\_markup · html\_reflection · /fixtures/reflect · 1 request
- stored\_note · stored\_xss · /fixtures/notes · 3 requests
- browser\_review · manual · /fixtures/manual-review · 0 requests
- auto\_d7fef361c354f71b · headers · /fixtures/headers · 1 request

## Scanned files

- fixture-api/openapi.yaml · 92d6ffdf8cfc41533061526c8600b64b36be4a3998a27cdbd1a16491b5f4ad46

## Skipped operations

- GET fixture-api/fixtures/item1 · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/manual-review · Declared manual review; no automatic request.
- POST fixture-api/fixtures/notes · Handled by an explicit approved fixture case.
- DELETE fixture-api/fixtures/notes/{id} · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/notes/{id} · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/public-leak · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/reflect · Handled by an explicit approved fixture case.
- GET fixture-api/fixtures/search · Handled by an explicit approved fixture case.
- POST fixture-api/fixtures/search-json · Handled by an explicit approved fixture case.

## Coverage notes

- Automatic selection is limited to approved concrete GET paths. Other operations need explicit fixture cases or human review.

