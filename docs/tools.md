# Scanner selection and rule catalogue

ScopeAudit 1.9.0 supports static review, explicit API and web checks, and exact-address TCP service inventory on a small Ubuntu host. The operator approves each input and live target. The application supplies each static scanner with the selected file or parsed dependency, which keeps repository hooks and build instructions out of the execution path.

## Optional tools for API cases

Run `audit tool-plan ./api-scope.json` or add `--case CASE_ID` to see a plan for one approved API case. This command reads the scope and prints the case ID, tool choice, license, official documentation and steps. It does not install or invoke an external tool, send requests, or read account tokens. The separate `web-check` and `service-scan` commands have their own exact scope policies and budgets. Other external tools have their own request volume and require a separate operating decision under the authorization.

Each plan also gives the built-in request cost. For a `manual` case, it prints the selected review category, a specific review step and success criterion from the fixed catalog. A manual plan has request cost zero and no tool evidence until an authorized reviewer performs that work.

| Case | Built-in check | Optional operator tool and use |
|---|---|---|
| Object access | Reuse the owner and peer accounts against one declared fixture; compare status and fixture visibility. | **OWASP ZAP**, Apache-2.0: use manual request mode with each test account to review the same object read and save redacted evidence. No active scan is part of ScopeAudit. [ZAP API and passive scan notes](https://www.zaproxy.org/docs/api/) · [License](https://github.com/zaproxy/zaproxy/blob/main/LEGALNOTICE.md) |
| Anonymous access | Compare an owned fixture response with and without a test-account token. | Review the intended public/private boundary and role matrix with approved accounts; do not infer authorization for other objects. |
| SQL injection indicator | Compare one baseline and two Boolean fixture requests on the declared parameter. | **sqlmap**, GPL-2.0-or-later with upstream exceptions: only after separately approving its request volume, provide a private captured request, select the single declared parameter, and use detection level 1, risk 1, Boolean technique and one thread. Do not enable database enumeration, dumping, operating-system access or crawling in this workflow. The request file can contain a token: keep it outside the repository at mode 0600 and delete it after review. [Official usage](https://github.com/sqlmapproject/sqlmap/wiki/usage) · [License](https://github.com/sqlmapproject/sqlmap/blob/master/LICENSE) |
| Stored HTML script element | Create one disposable note, inspect HTML encoding and remove the fixture. | **OWASP ZAP**, Apache-2.0: use manual explore and passive review of the approved page, then check the rendered output in an isolated browser if that context is approved. ZAP's passive scanner alone cannot confirm XSS; active scanning is a separate, potentially disruptive activity. [ZAP API and scanner behavior](https://www.zaproxy.org/docs/api/) |
| Inert reflected HTML marker | Send one non-executable marker to the declared query parameter and inspect HTML encoding. | **OWASP ZAP**, Apache-2.0: inspect the same response in its browser context under the approved test account. Raw markup is an injection lead, not proof of executable XSS. |
| Required header names | Check declared response header names on one route. | Review actual values and browser behavior for the route; a present name alone does not prove an effective policy. |
| Manual category | Record a specific route, category and review criterion without a request. | Follow the application-specific review step from `audit test-catalog`, gather authorized evidence separately, then document the human decision. |

For a separately approved sqlmap run on a test fixture, a minimal detection-only command shape is `sqlmap -r PRIVATE_REQUEST_FILE -p DECLARED_PARAMETER --level=1 --risk=1 --technique=B --threads=1`. The operator must first review the exact request and target, set a separate request/time budget, and monitor the run. ScopeAudit does not produce or execute this command automatically; its own bounded fixture check is the default.

| Component | Version / license | Why it was selected and how it is used |
|---|---|---|
| Bandit | 1.9.4 · Apache-2.0 | Its AST plugins provide Python file/line findings and separate severity and confidence. The adapter invokes the installed module with isolation, fixed test IDs, JSON output and standard input in an empty temporary directory. It projects the rule, line and ratings into the report. [Project and license](https://github.com/PyCQA/bandit/tree/1.9.4) · [CLI reference](https://bandit.readthedocs.io/en/latest/man/bandit.html) |
| pip-audit | 2.10.1 · Apache-2.0 | Its pinned PyPI service adapter maps a resolved package/version to applicable advisories and fixed versions. ScopeAudit calls the service layer directly with a parsed pair. This avoids dependency resolution and source distribution builds. [Project and security model](https://github.com/pypa/pip-audit) · [License](https://github.com/pypa/pip-audit/blob/main/LICENSE) · [PyPI JSON API](https://docs.pypi.org/api/json/) |
| detect-secrets | 1.5.0 · Apache-2.0 | Its keyword, private-key, AWS, GitHub, OpenAI and Slack detectors can match a line in memory. ScopeAudit uses their string-match methods and adds fixed token patterns. It never invokes credential verification. Only the rule and line are retained. [Project](https://github.com/Yelp/detect-secrets/tree/v1.5.0) · [License](https://github.com/Yelp/detect-secrets/blob/v1.5.0/LICENSE) |
| PyYAML + ScopeAudit rules | 6.0.4 · MIT for PyYAML | The YAML composer exposes key paths and source marks for Compose, workflow and OpenAPI rules. The base loader represents scalars without constructing application objects. The Dockerfile rule tracks the final stage's explicit USER instruction. [PyYAML documentation](https://pyyaml.org/wiki/PyYAMLDocumentation) · [License](https://github.com/yaml/pyyaml/blob/main/LICENSE) |

Semgrep Community Edition 1.187.0 is LGPL-2.1. The installer extracts the native engine and shared libraries from the pinned official Linux wheel. ScopeAudit supplies two local rules, matching explicit TLS verification bypass in Python Requests and HTTPS agents in JavaScript/TypeScript. OSV-Scanner 2.7.1 is Apache-2.0. It scans one private copy of an npm v2/v3 lock, with offline mode, dependency resolution disabled, and package coverage checked. Both receive a fixed command, a fresh working directory and a restricted environment. [Semgrep license](https://github.com/semgrep/semgrep/blob/v1.187.0/LICENSE) · [OSV-Scanner license](https://github.com/google/osv-scanner/blob/v2.7.1/LICENSE)

Nmap 7.94 from pinned Ubuntu 24.04 packages is a separately installed tool under the **Nmap Public Source License**. ScopeAudit supplies literal IPv4 addresses and declared TCP ports to a fixed unprivileged connect scan, then optionally runs light service/version detection on observed open ports. It parses only Nmap XML, never shell output or NSE script text, and does not bundle the Nmap binary in its Apache-2.0 archive. `service-research` uses NVD's official CVE API for sanitized versioned CPEs, reporting candidates with low confidence. [Nmap license](https://nmap.org/book/man-legal.html) · [Version detection](https://nmap.org/book/man-version-detection.html) · [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) · [Service workflow](services.md)

Two established scanners can contribute additional coverage through supplied SARIF. Trivy covers multiple package ecosystems and misconfiguration classes under Apache-2.0. Gitleaks provides broader dedicated secret detectors under MIT. Organizations already running these tools in CI can authorize individual report files. Import projection, location matching and deduplication follow the same rules as other user-supplied SARIF. [Trivy repository](https://github.com/aquasecurity/trivy) · [Trivy license](https://github.com/aquasecurity/trivy/blob/main/LICENSE) · [Gitleaks repository](https://github.com/gitleaks/gitleaks) · [Gitleaks CLI license](https://github.com/gitleaks/gitleaks/blob/master/LICENSE)

## ASVS references

Mappings are review leads against release **5.0.0**. A static observation cannot establish conformity for a whole requirement. Use the scope, production architecture and remediation policy when deciding applicability. The identifiers below reference the official versioned requirements. [OWASP ASVS 5.0.0 release](https://github.com/OWASP/ASVS/releases/tag/v5.0.0) · [English requirements CSV](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

| Rule | Observation | Related requirement and interpretation |
|---|---|---|
| SECRET | Candidate embedded credential | v5.0.0-13.3.1 · secret management and exclusion from application source/artifacts |
| B602 | Subprocess with shell enabled | v5.0.0-1.2.5 · review OS command construction and external arguments |
| B608 | SQL constructed from strings | v5.0.0-1.2.4 · review parameter binding and injection defenses |
| B501 | TLS certificate verification disabled | v5.0.0-12.3.2 · validate server certificates in a TLS client |
| CI-TLS | Git TLS verification disabled in CI variables | v5.0.0-12.3.2 · related client behavior, applied as a pipeline review lead |
| API-HTTP | Plaintext server advertised | v5.0.0-12.2.1 · applies when the API endpoint is externally facing |
| DEP-ADVISORY | Known vulnerable pinned version | v5.0.0-15.2.1 · check whether the organization’s remediation window has elapsed |

B307 (eval), B506 (YAML loading), DEP-PIN (unsupported requirement entry), DOCKER-ROOT, COMPOSE-PRIV and CI-WRITE have local guidance. Generic SARIF and CI findings require examination of the originating evidence. The `asvs` list is empty where the profile supplies no direct mapping. Bandit contributes native ratings, secret matches use medium confidence, structural configuration matches use high confidence, and generic evidence uses low confidence. Review the catalogue in `scopeaudit/analysis.py` for the exact remediation templates.

## Provider contracts

The adapters send text to fixed endpoints using HTTPS for hosted services and loopback HTTP for Ollama. They omit tool definitions. Selecting a model that supports the corresponding endpoint is part of the operator configuration. [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) · [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create) · [Gemini generateContent](https://ai.google.dev/api/generate-content) · [Ollama chat](https://docs.ollama.com/api/chat)

