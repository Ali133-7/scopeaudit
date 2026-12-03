# ScopeAudit methodology map

Outcomes describe declared cases and sample evidence only. A passed sample does not verify a whole risk category, operation, role, parameter or application.

OpenAPI: fixture-api/openapi.yaml · 10 documented operations

## OWASP API Top 10 (2023)

| ID | Area | Sample outcome | Cases | Evidence | Next review |
| --- | --- | --- | --- | --- | --- |
| API1:2023 | Broken Object Level Authorization | lead | owned\_object | http-b191ff4cf5a8ba57a0686eed | Check every object action, role and ownership state using only owned fixtures. |
| API2:2023 | Broken Authentication | lead | anonymous\_object | http-fcb355480acfccf1b42c6e79 | Review login, recovery, token lifecycle and session invalidation with owned accounts. |
| API3:2023 | Broken Object Property Level Authorization | unassessed |  |  | Compare visible and writable object fields across approved roles and states. |
| API4:2023 | Unrestricted Resource Consumption | unassessed |  |  | Review owner-approved resource limits without load or denial-of-service testing. |
| API5:2023 | Broken Function Level Authorization | unassessed |  |  | Compare sensitive function access across approved low- and high-privilege roles. |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | unassessed |  |  | Document business invariants and controlled state transitions on disposable data. |
| API7:2023 | Server Side Request Forgery | unassessed |  |  | Review URL-fetching sinks with an owner-controlled callback and approved destination. |
| API8:2023 | Security Misconfiguration | lead | auto\_d7fef361c354f71b | http-dd82ce8e906ac63e5a815af3 | Review applicability and values of headers, CORS, transport and deployment settings. |
| API9:2023 | Improper Inventory Management | unassessed |  |  | Reconcile documented routes and versions with the owner&\#x27;s deployed inventory. |
| API10:2023 | Unsafe Consumption of APIs | unassessed |  |  | Trace third-party data into validation, trust and error-handling boundaries. |

## OWASP WSTG domains (v4.2)

| ID | Area | Sample outcome | Cases | Evidence | Next review |
| --- | --- | --- | --- | --- | --- |
| WSTG-INFO | Information Gathering | unassessed |  |  | Reconcile only approved source, OpenAPI and observed routes with the owner. |
| WSTG-CONF | Configuration and Deployment | lead | auto\_d7fef361c354f71b | http-dd82ce8e906ac63e5a815af3 | Review Docker, CI, transport, headers and exposed deployment settings. |
| WSTG-IDNT | Identity Management | unassessed |  |  | Review identity creation, roles and account lifecycle on owned accounts. |
| WSTG-ATHN | Authentication | lead | anonymous\_object | http-fcb355480acfccf1b42c6e79 | Review login, recovery, MFA and alternative authentication paths. |
| WSTG-ATHZ | Authorization | lead | owned\_object | http-b191ff4cf5a8ba57a0686eed | Check object, property and function decisions for every approved role. |
| WSTG-SESS | Session Management | unassessed |  |  | Review cookie attributes, rotation, logout, expiration and CSRF defenses. |
| WSTG-INPV | Input Validation | lead | browser\_review, reflected\_markup, search\_fixture, search\_json\_fixture, stored\_note | http-0d0a22e8c82d0c97d07408b8, http-2ace7115fa9e3bda0885a0a2, http-9cfe26984fe3be908741dbe8, http-bd0c7e9c6c7a9ad8eab0fca9 | Trace each authorized input through validation and output contexts; fixture indicators are partial. |
| WSTG-ERRH | Error Handling | unassessed |  |  | Review redacted errors and security event handling on owned requests. |
| WSTG-CRYP | Weak Cryptography | unassessed |  |  | Review key storage, TLS trust and cryptographic design in approved code and settings. |
| WSTG-BUSL | Business Logic | unassessed |  |  | Document business invariants and test only disposable approved transitions. |
| WSTG-CLNT | Client-side | lead | browser\_review, reflected\_markup, stored\_note | http-9cfe26984fe3be908741dbe8, http-bd0c7e9c6c7a9ad8eab0fca9 | Inspect browser execution context, storage and origin policy in an isolated test browser. |

## References

- [OWASP API Top 10 (2023)](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
- [OWASP WSTG v4.2](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/)
- [OWASP ASVS 5.0.0](https://asvs.owasp.org/)
