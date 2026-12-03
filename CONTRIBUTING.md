# Contributing

Thank you for improving ScopeAudit. Submit changes on a dedicated branch and describe the threat model, scope and expected behavior. Include focused tests for a new rule or adapter and update the English and Arabic operator guides when the command or report format changes.

Run the locked Ubuntu 24.04 setup in `README.md`, then:

```bash
.venv/bin/python -B -m unittest discover -s tests -q
.venv/bin/python -B examples/run_api_demo.py ./new-api-demo
.venv/bin/python -B examples/run_auto_demo.py ./new-auto-demo
```

Never commit real credentials, private source, authorization documents, production target lists or raw scanner traffic. Demonstrations must use synthetic data and loopback or an owned local fixture. A new active check must have explicit scope fields, a request budget, exact host/path enforcement, response redaction, vulnerable and fixed fixture tests, and honest coverage status. Do not add automatic execution of third-party active scanners from plan or report data.

Security issues should follow `SECURITY.md` rather than a public pull request.

