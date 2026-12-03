# ScopeAudit review

Job **e87fd16b97624bc1** · 0 findings · 0 files

Authorization LOCAL-API-FIXTURE · Completed 2026-12-01T17:37:58.529997+00:00

## API test results

- object · passed · The owner reads the fixture and the other account is denied. · http-f288c0e31dfe4b58f715d1a5
  - Observed: {&quot;other\_fixture\_visible&quot;: false, &quot;other\_status&quot;: 403, &quot;owner\_fixture\_visible&quot;: true, &quot;owner\_status&quot;: 200}
- search · passed · All probes returned the same fixture visibility. · http-1caf51d09df80f29d16654f1
  - Observed: {&quot;fixture\_visible&quot;: \[true, true, true\], &quot;statuses&quot;: \[200, 200, 200\]}
- note · passed · The stored fixture is HTML encoded. · http-e3d446268df0d324773bf3f3
  - Observed: {&quot;cleanup\_status&quot;: 204, &quot;create\_status&quot;: 201, &quot;html\_encoded&quot;: true, &quot;raw\_script\_element&quot;: false, &quot;view\_status&quot;: 200}

