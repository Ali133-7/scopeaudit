# `testphp.vulnweb.com` trial · 2026-12-04 (Asia/Baghdad)

This is a record of an actual, bounded ScopeAudit 2.3.0 run on the Ubuntu VPS, not a list of known vulnerabilities in the test application. [Invicti describes this exact host as open to public testing](https://www.acunetix.com/blog/web-security-zone/how-to-verify-a-cross-site-scripting-vulnerability/). The scope file limits the trial to the DNS-returned IPv4 address `44.228.249.3`, TCP ports 80 and 443, and two offline URL leads. The grant window recorded for this one-time trial expires on 2026-12-05T00:00:00Z. Future runs need a new scope and a fresh DNS check.

## Actual observations

| Stage | Result | Evidence |
| --- | --- | --- |
| Scope validation | Passed | Scope SHA-256 `7e2b2ac3ad49f942187fd48f171a3e8bb7ea6be04460828368be32e75ac436d1` |
| Offline URL plan | 2 accepted routes: `/` and `/listproducts.php` with parameter name `article` | [Plan](web-plan.json); the URLs came from this trial's manually supplied list, not a crawler |
| TCP inventory | `44.228.249.3:80/tcp` filtered | `nmap-cea1be66657bace2ad557e06` |
| TCP inventory | `44.228.249.3:443/tcp` filtered | `nmap-c6bd47d1ad7053a69eb36eeb` |
| HTTP/HTTPS reachability | Both requests timed out from the VPS; both also timed out from the workstation | Independent connectivity checks, not ScopeAudit findings |
| Service version, CPE and advisory matching | No banner or CPE was available | No version-based candidate was created |
| Web, SQL injection, XSS and access-control checks | Not executed; the host did not respond, and this build's live web module also requires HTTPS for an external origin | No vulnerability result is claimed |
| Findings | **0** | [JSON](report.json), [Markdown](report.md), [SARIF](report.sarif) |

The historical XSS example in Invicti's article is a public reference, not an observation from this run. A `filtered` port means Nmap did not establish a TCP connection from this VPS; it does not prove the service is down for every location or that the application is secure. The SARIF export is valid and has an empty results array because no vulnerability finding was produced.

The trial used the app's `service-plan`, `service-scan`, `web-plan`, `status`, and `export` commands. Nmap was pinned at 7.94 with TCP connect only, one exact IPv4 target, two ports, maximum rate 1, a 1000 ms scan delay and no retries. Job ID: `cbf44facf207487e`.

## Independent rerun on ScopeAudit 2.3.1

At 2026-12-03T22:24:53Z, a fresh `service-scan` job (`84bc9f61b82f49b0`) checked the same DNS-returned address and approved ports. [The new JSON report](recheck/report.json) again records 80/tcp and 443/tcp as `filtered`, with zero open ports and zero vulnerability findings. [The independent reachability record](recheck/reachability.json) shows a five-second TCP connection timeout for both HTTP and HTTPS; the HTTP status remained `000`. The [SARIF export](recheck/report.sarif) has zero results. [Manual reproduction steps and limits](recheck/MANUAL.md) explain how to verify these observations without treating the absence of findings as a clean bill of health.

ScopeAudit 2.3.2 then used a separate [credential-free HTTP policy](connection-scope.json) to prepare a three-request web plan and diagnose the target. [The connection record](connection/target-check.json) confirmed the exact DNS/IP match, but both approved ports timed out. The [live web job](connection/web-check-status.json) paused on its first connection failure and produced no vulnerability report. See [the diagnosis and manual recovery steps](connection/RESULTS.md).
