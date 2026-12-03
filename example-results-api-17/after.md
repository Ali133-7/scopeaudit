# ScopeAudit review

Job **45bffcc663df49bd** · 0 findings · 0 files

Authorization LOCAL-LOOPBACK-API-DEMO · Completed 2026-12-02T16:29:43.311901+00:00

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
- required\_headers · passed · Declared response headers are present. · http-32c8f111b54244368bca987f
  - Observed: {&quot;missing\_headers&quot;: \[\], &quot;required\_headers&quot;: \[&quot;referrer-policy&quot;, &quot;x-content-type-options&quot;\], &quot;response\_status&quot;: 200}
- stored\_note · passed · The stored fixture is HTML encoded. · http-eb9a2c3ef075786737885a0d
  - Observed: {&quot;cleanup\_status&quot;: 204, &quot;create\_status&quot;: 201, &quot;html\_encoded&quot;: true, &quot;raw\_script\_element&quot;: false, &quot;view\_status&quot;: 200}
- dom\_review · needs\_review · This category requires application-specific human evidence.
  - Observed: {&quot;category&quot;: &quot;dom\_xss&quot;, &quot;method&quot;: &quot;GET&quot;, &quot;path&quot;: &quot;/fixtures/manual-review&quot;, &quot;review\_step&quot;: &quot;Trace a controlled marker from a browser input to DOM sinks in an isolated test browser.&quot;, &quot;success\_criterion&quot;: &quot;Record the sink and browser result without exposing another user&\#x27;s data.&quot;}

