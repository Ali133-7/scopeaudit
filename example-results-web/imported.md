# ScopeAudit review

Job **example-web-import** · 3 findings · 2 files

Authorization LOCAL-WEB-FIXTURE · Completed 2026-12-01T22:20:41.098583+00:00

## External result coverage

{&quot;nuclei-jsonl&quot;: {&quot;accepted&quot;: 2, &quot;duplicate&quot;: 0, &quot;invalid&quot;: 0, &quot;out\_of\_scope&quot;: 0}, &quot;zap-json&quot;: {&quot;accepted&quot;: 1, &quot;duplicate&quot;: 0, &quot;invalid&quot;: 0, &quot;out\_of\_scope&quot;: 0}}

## Correlated web observations

- app.example.test/api/items · xss · q · needs\_review · web-c7457207583b3444351c184c, web-d689ecdf882e62cf5e55119f
- app.example.test/api/notes · other · path · needs\_review · web-91e5b86a50a599a545e2972f

## Scanned files

- web/operator-supplied nuclei-jsonl · 8d64730ce06a2d39884ec350037445c2b1def5dece1451d7d75880386d8e44bd
- web/operator-supplied zap-json · 38683a3e96ae68b82ef28650bf41ffd75ccbdbdcc8ffbc22b506e0454bc3fd3d

## Skipped files


## Coverage notes

- External tool observations require human review; request and response bodies were discarded.

## ZAP-40012 · web/app.example.test/api/items

**MEDIUM** · medium confidence · ZAP

ZAP reported a xss observation; review its rule and application context.

**Suggested fix** Review context-aware output encoding and validate the finding on an approved fixture.

**Related ASVS** v5.0.0-1.2.1

**Evidence** web-d689ecdf882e62cf5e55119f · ZAP/40012

**Verification** manual.review · Inspect the cited source location and apply this rule&\#x27;s remediation: Review context-aware output encoding and validate the finding on an approved fixture. An owner confirms the reviewed change and records a passing check against this file.

## NUCLEI-demo-xss-reflection · web/app.example.test/api/items

**MEDIUM** · low confidence · Nuclei

Nuclei reported a xss observation; review its rule and application context.

**Suggested fix** Review context-aware output encoding and validate the finding on an approved fixture.

**Related ASVS** v5.0.0-1.2.1

**Evidence** web-c7457207583b3444351c184c · Nuclei/demo-xss-reflection

**Verification** manual.review · Inspect the cited source location and apply this rule&\#x27;s remediation: Review context-aware output encoding and validate the finding on an approved fixture. An owner confirms the reviewed change and records a passing check against this file.

## NUCLEI-demo-config-check · web/app.example.test/api/notes

**LOW** · low confidence · Nuclei

Nuclei reported a other observation; review its rule and application context.

**Suggested fix** Review the scanner rule, application context and a safe local verification plan.

**Evidence** web-91e5b86a50a599a545e2972f · Nuclei/demo-config-check

**Verification** manual.review · Inspect the cited source location and apply this rule&\#x27;s remediation: Review the scanner rule, application context and a safe local verification plan. An owner confirms the reviewed change and records a passing check against this file.

