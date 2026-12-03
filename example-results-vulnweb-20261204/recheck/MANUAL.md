# Manual verification of the 2026-12-04 rerun

This rerun used ScopeAudit 2.3.1 on the Ubuntu VPS and job `84bc9f61b82f49b0`. The [scope](../scope.json) authorizes only one IPv4 address and TCP ports 80 and 443 for this trial. The recorded time window ends on 2026-12-05T00:00:00Z; use a newly reviewed scope and fresh DNS resolution for any later run. [Invicti identifies this exact host as a public test site](https://www.acunetix.com/blog/web-security-zone/how-to-verify-a-cross-site-scripting-vulnerability/).

## Results to inspect

| Evidence | Observed value | Where to inspect |
| --- | --- | --- |
| DNS A record | `44.228.249.3` | [`reachability.json`](reachability.json) |
| ScopeAudit job | Completed; one target checkpointed | [`status.json`](status.json) |
| TCP 80 | `filtered`, Nmap evidence `nmap-198a95c093886cbf8f22f81d` | [`report.json`](report.json) → `network_services` |
| TCP 443 | `filtered`, Nmap evidence `nmap-39b57847a7a630a29bdd0117` | [`report.json`](report.json) → `network_services` |
| Direct HTTP/HTTPS | `curl` exit code 28 and HTTP status `000` for each | [`reachability.json`](reachability.json) |
| Vulnerability findings | 0; SARIF result list empty | [`report.json`](report.json), [`report.sarif`](report.sarif) |

Run these read-only checks from your own permitted environment while the scope is valid:

```bash
getent ahostsv4 testphp.vulnweb.com
curl --noproxy '*' -I --connect-timeout 5 --max-time 8 http://testphp.vulnweb.com/
curl --noproxy '*' -I --connect-timeout 5 --max-time 8 https://testphp.vulnweb.com/
```

On the VPS release, inspect or rerun the bounded ScopeAudit job:

```bash
cd /home/deploy/scopeaudit-2.3.1-release-20261204/scopeaudit-2.3.1
.venv/bin/python -B auditctl --state /home/deploy/scopeaudit-2.3.1-release-20261204/recheck-state status 84bc9f61b82f49b0
.venv/bin/python -B auditctl --state /home/deploy/scopeaudit-2.3.1-release-20261204/new-state service-plan example-results-vulnweb-20261204/scope.json
.venv/bin/python -B auditctl --state /home/deploy/scopeaudit-2.3.1-release-20261204/new-state service-scan example-results-vulnweb-20261204/scope.json
```

The Nmap result and independent connection failures agree that **this VPS could not establish TCP connections** to the two approved ports at the time of the rerun. They do not establish why traffic was filtered, whether other networks can reach the host, or whether its application has vulnerabilities. No SQL injection, XSS, access-control or service-version result was obtained. The public XSS example in Invicti's article is historical reference material, not a finding from this rerun.

If the site responds later, verify DNS and the scope first, then make a new bounded plan. An inert marker submitted to the published `article` parameter could provide a reflection lead; seeing the marker alone would not confirm script execution or XSS. Keep any new application response and test result separate from these connectivity records.
