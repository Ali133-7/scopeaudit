"""Fixed manual review categories for checks that need application-specific evidence."""

MANUAL = {
    "authentication": ("Review login, recovery, MFA and session transitions using owned accounts.",
                       "Record a reproducible role-specific outcome and the intended authentication rule."),
    "authorization": ("Review object, function and property permissions across owned test roles.",
                      "Record denied and allowed responses for the same owned fixture."),
    "object_property_authorization": ("Compare allowed response fields and permitted updates across owned test roles.",
                                      "Record the exact property-level rule and an owned fixture response or update."),
    "function_authorization": ("Review each sensitive function with approved low- and high-privilege test roles.",
                               "Record a denied low-privilege action and an allowed owner action on disposable state."),
    "session_management": ("Review token issuance, rotation, expiry, logout and session binding on owned accounts.",
                           "Record that expired or revoked test sessions cannot access the owned fixture."),
    "csrf": ("Review state-changing browser requests and their CSRF defenses in an approved fixture.",
             "Show that a cross-site request cannot change the owned fixture without authorization."),
    "dom_xss": ("Trace a controlled marker from a browser input to DOM sinks in an isolated test browser.",
                "Record the sink and browser result without exposing another user's data."),
    "input_validation": ("Review untrusted fields at query, command, template and deserialization boundaries using synthetic inputs.",
                         "Record the validation boundary and safe handling of the approved fixture."),
    "injection_variants": ("Review command, template, NoSQL, path and deserialization boundaries in approved source and isolated fixtures.",
                           "Record the exact input sink and a bounded safe test or code-level control."),
    "ssrf": ("Review server-side URL fetching only with a controlled callback and approved destination.",
             "Record the callback evidence and confirm no unintended destination was contacted."),
    "file_upload": ("Review an owned disposable upload, validation and retrieval lifecycle.",
                    "Record accepted types, storage behavior and cleanup of the owned file."),
    "cors": ("Review allowed origins and credential handling for approved browser API routes.",
             "Record that a disallowed test origin receives no credentialed access."),
    "redirects": ("Review user-controlled navigation destinations on a disposable owned flow.",
                  "Record that unapproved destinations are rejected or normalized safely."),
    "business_logic": ("Compare the intended workflow with controlled role and state transitions.",
                       "Record the violated invariant and a repeatable owned-fixture test."),
    "race_conditions": ("Review concurrency-sensitive operations on disposable owned state.",
                        "Record the invariant, bounded concurrency and final owned state."),
    "resource_limits": ("Review documented limits using a separate low-volume test plan.",
                        "Record configured limits and evidence without degrading service."),
    "api_inventory": ("Compare authorized OpenAPI operations with deployed routes, versions and documented owners.",
                      "Record the owner and disposition of every undocumented or obsolete route found."),
    "websockets": ("Review handshake authentication, origin checks and message authorization on an owned channel.",
                   "Record rejection of unauthorized test messages and session expiry behavior."),
    "cryptography": ("Review key handling, TLS trust and cryptographic design from approved code and configuration.",
                     "Record the exact implementation and applicable control."),
    "error_handling": ("Review errors for sensitive data exposure using owned requests.",
                       "Record a redacted error and the intended response policy."),
    "sensitive_data": ("Trace approved personal or secret data through response, storage, cache and log boundaries.",
                       "Record that the owned fixture is absent from unintended outputs and retained only as intended."),
    "cookie_security": ("Inspect explicitly named session cookies and their Secure, HttpOnly and SameSite policy.",
                        "Record the intended cookie role and verify the applicable attributes without storing its value."),
    "cache_behavior": ("Review cache policy on responses known to carry owned sensitive data.",
                       "Record that the sensitive response is not stored by unintended browser or shared caches."),
    "logging": ("Review security event capture and redaction for an owned test action.",
                "Record a traceable event without tokens or sensitive response content."),
    "third_party": ("Review externally supplied data and service trust boundaries.",
                    "Record the owned data flow and validation boundary."),
}

OWASP_WSTG = "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/"
OWASP_API = "https://api-security.owasp.org/editions/2023/en/0x11-t10/"

AUTOMATED = {
    "access": 2, "anonymous_access": 2, "sqli": 3,
    "stored_xss": 3, "html_reflection": 1, "headers": 1, "cookie_flags": 1,
}


def catalog():
    return {"automated_fixture_cases": [{"type": name, "requests": count}
                                        for name, count in AUTOMATED.items()],
            "manual_categories": [{"id": name, "review_step": step, "success_criterion": criterion}
                                  for name, (step, criterion) in MANUAL.items()],
            "references": {"OWASP_WSTG_4_2": OWASP_WSTG, "OWASP_API_TOP_10_2023": OWASP_API},
            "note": "The catalog guides scoped cases; it does not claim universal vulnerability coverage."}
