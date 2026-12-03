# Connection diagnosis and bounded web plan

ScopeAudit 2.3.2 was run on the Ubuntu VPS on 2026-12-04 (Asia/Baghdad) against the exact, time-limited [test-site scope](../connection-scope.json). [Invicti states that this host is open to public testing](https://www.acunetix.com/blog/web-security-zone/how-to-verify-a-cross-site-scripting-vulnerability/). This scope expires on 2026-12-05T00:00:00Z; later runs require a new review of authorization and DNS.

| Step | Actual result | Evidence |
| --- | --- | --- |
| Scope validation | Passed | Scope SHA-256 `56fef53dc8192e33e280d7e2306295b34b69086103aa8dec548684fdbee62890` |
| DNS/IP binding | Exact match: `testphp.vulnweb.com` → approved `44.228.249.3` | [Target check](target-check.json) |
| TCP 80 | Connection timed out after one approved four-second attempt | `connect-464b5ffaf0e48c23ca4b28f8` |
| TCP 443 | Connection timed out after one approved four-second attempt | `connect-c022f4bcccf8dbcc865a5ff9` |
| Offline web plan | Two exact paths, three-request ceiling, one nonsensitive `article` parameter | [Web plan](web-check-plan.json) |
| Live web job | Paused after its first approved GET could not connect; zero route checks checkpointed | [Job status](web-check-status.json), ID `ec2d46fa4f244c94` |
| Vulnerability findings | None from this attempt; the application did not return a response | No web report was issued from the paused job |

The public HTTP option was enabled explicitly and no credentials were configured. ScopeAudit did not follow redirects, use a proxy, expand hosts or run external active scanners. The tool did not infer that a timeout means the application is secure or vulnerable. A healthy control site returned HTTP 200 from the same VPS and workstation during this diagnosis, while the test host timed out from both. This narrows the failure to target reachability from these environments; it does not identify the remote network device or server responsible.

## Manual recovery

Confirm that the scope is still valid and the exact DNS A record is still approved. Then run `target-check` again. When TCP 80 connects, review `web-check-plan.json` and resume job `ec2d46fa4f244c94` with the same scope and URL list:

```bash
cd /home/deploy/scopeaudit-2.3.2-release-20261204/scopeaudit-2.3.2
.venv/bin/python -B auditctl --state /home/deploy/scopeaudit-2.3.2-release-20261204/live-state target-check example-results-vulnweb-20261204/connection-scope.json
.venv/bin/python -B auditctl --state /home/deploy/scopeaudit-2.3.2-release-20261204/live-state status ec2d46fa4f244c94
.venv/bin/python -B auditctl --state /home/deploy/scopeaudit-2.3.2-release-20261204/live-state resume ec2d46fa4f244c94
```

A resumed job rechecks scope and URL hashes before repeating the bounded read-only GET checks. If the authorization window has expired or the approved DNS address changed, review a new scope and start a new job. Refused access, HTTP protection responses and certificate errors require review; this workflow does not evade them.
