# Exact-address TCP inventory and public advisory candidates

ScopeAudit 1.9 adds a staged service workflow for an operator with explicit permission to inspect particular IP addresses and TCP ports. The [OWASP WSTG information-gathering overview](https://wstg.owasp.org/latest/05-Information_Gathering/00-Information_Gathering_Overview/) starts by identifying in-scope hosts and technologies; [WSTG-INFO-02](https://wstg.owasp.org/latest/05-Information_Gathering/02-Fingerprint_Web_Server/) describes server fingerprinting. Nmap's [XML output](https://nmap.org/book/output-formats-xml-output.html) is the supported machine-readable format. This workflow inventories exposure and produces **candidate** public advisories. It does not validate exploitability.

## Configure and plan

Copy [`examples/service-scope.json`](../examples/service-scope.json) to a private location. Replace its expired placeholder grant with the actual written reference and active window. `network.targets` lists 1–4 exact IPv4 addresses, each with 1–64 explicit TCP ports; the whole job is limited to 128 address-port pairs. DNS names, subdomain wildcards, CIDR notation, port ranges and IPv6 are not accepted in this release. This keeps the requested scan from expanding through DNS or network notation. ScopeAudit never scans a target from an imported XML file unless it is separately listed in the live scope.

`network.methods` is `['connect']` or `['connect','version']`. The first method uses unprivileged TCP connect scanning (`-sT`) on declared ports. If version detection is enabled, a second scan uses Nmap's [`-sV --version-light`](https://nmap.org/book/man-version-detection.html) **only on ports observed open** in the first phase. Light mode is intensity 2, which reduces probes but may miss a version. Nmap may automatically run its special version-category scripts with `-sV`; no user-selected NSE scripts, `-A`, OS guessing, brute force, exploit or vulnerability categories are launched. [Nmap documents](https://nmap.org/book/man-nse.html) that broad script categories may include intrusive behavior.

The configured `max_rate` (1–20 packets/second) and `scan_delay_ms` (100–2000 ms) constrain port-scan timing, while `max_retries` (0–1), `host_timeout_seconds` (10–300) and job/task deadlines bound the work. [Nmap notes](https://nmap.org/book/man-performance.html) that `--max-rate` controls port and host discovery scans, **not every service-version probe**. A host timeout, operator stop, authorization expiry or worker interruption ends the current unit. Completed targets persist as checkpoints for `resume`; failed units are restarted only by a fresh operator action.

The report proposes next checks from observed services: an opt-in NVD lookup when a versioned CPE exists, a manual build review when it does not, and a web review for HTTP services. A web review is marked `policy_ready` only when an exact `web_live.origin` already matches the observed IP and port. It still needs an approved URL list and exact paths; Nmap never expands the web scope or triggers `web-check` itself.

For one approved hostname and one exact IPv4 target, `audit target-check ./scope.json --output ./connectivity.json` resolves current DNS A records and probes at most four declared TCP ports. It connects only to the configured IP when DNS includes it. DNS failure or mismatch sends no TCP traffic. Each port gets one attempt plus at most the single retry declared by `network.max_retries`; only a timeout is retried. The JSON result distinguishes DNS mismatch, TCP timeout, refusal and open connection, and gives a concrete next step. This diagnostic is separate from Nmap's service-version inventory and does not infer vulnerabilities.

```bash
python3 -B deploy/install_nmap.py   # optional separate NPSL package installation on Ubuntu 24.04 x86-64
audit validate ./service-scope.json
audit service-plan ./service-scope.json
audit service-scan ./service-scope.json
audit status JOB_ID
audit export JOB_ID --format md --output ./services.md
audit export JOB_ID --format json --output ./services.json
audit export JOB_ID --format sarif --output ./services.sarif
```

The installer downloads pinned Ubuntu packages, verifies their SHA-256 values, and extracts them into `.tools/nmap`; it never bundles Nmap in the ScopeAudit release archive. A separately installed `/usr/bin/nmap` is also supported when it reports the pinned 7.94 family. Nmap is licensed under the [Nmap Public Source License](https://nmap.org/book/man-legal.html), which has important redistribution and commercial-use terms. Review those terms before packaging Nmap with another product. ScopeAudit itself remains Apache-2.0.

## Import and research

`service-import` accepts a successfully completed Nmap XML file of at most 2 MiB. It parses only exact approved IP/port records, ignores NSE output and raw banners, and shows excluded records and reasons. The original XML can contain private targets and output; keep it in private storage. The report retains structured service state, product, version, CPE, source hash and an evidence ID. Use `--fixture` only for synthetic demonstration XML; it marks the report and downgrades derived advisory candidates to informational severity.

```bash
audit service-import ./service-scope.json --xml ./private-scan.xml
audit service-research SERVICE_JOB_ID --online
audit export RESEARCH_JOB_ID --format md --output ./service-candidates.md
```

`service-research` is a separate, explicit public lookup. It converts at most four simple, versioned Nmap CPE strings to CPE 2.3 and queries the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) with `cpeName` and `isVulnerable`. It sends **only the public CPE** to NVD, never the target IP, account token or private code. There is a six-second gap between distinct CPE queries and no retry on rate limiting. Results are cached by CPE; omit `--online` to reuse that cache. NVD matches receive CVE IDs, retrieval dates, available CVSS scores, source links and separate Nmap/NVD evidence IDs. A score informs ordering but finding confidence stays low and `needs_review`. NVD applicability may involve other products, vendor backports or an inaccurate Nmap fingerprint; use the vendor advisory and installed-build evidence before reporting a vulnerability. If NVD returns more than 20 results for a CPE, the report says the lookup is incomplete.

No CPE, no version or an unavailable NVD response never becomes “secure.” The service remains in inventory with a review note. Comparison is conservative when a candidate disappears; inspect the new version, vendor bulletin and changed exposure before marking remediation complete. Optional AI interpretation is disabled for this network path so private target identifiers are not sent to a model provider.

## Local acceptance

`python3 -B examples/run_service_demo.py ./service-demo` starts a disposable `127.0.0.1` listener on a random port, creates a one-hour local grant, runs `service-plan` and `service-scan`, and exports all three formats. The test suite also checks scope rejection, hostile XML handling, synthetic NVD matches and nonmatches, cache validation, and an actual Nmap run against loopback. No external target is scanned by the demo or tests.
