# ScopeAudit review

Job **7caae82ea5a04c09** · 3 findings · 4 files

Authorization LOCAL-GENERATED-FIXTURE · Completed 2026-11-30T20:51:13+00:00

## Scanned files

- demo/review/.github/workflows/test.yml · 0f80fb067434206484293cabd8f4f06d3562d433cb8fc03fdcc072be7c8a087d
- demo/review/app.py · c4b6ba1b52f79ea1e1e52a660bb31f01e11e41bfb2c23cc67d39ed93065871cb
- demo/review/package-lock.json · d6f9ac04c53c770fd2d2c96ec74431f5c99c8ab3ae05f2cde59aa9589ed35a04
- demo/review/requirements.txt · e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

## Skipped files

- demo/review/compose.yaml · Unsupported or unauthorized source category
- demo/review/Dockerfile · Unsupported or unauthorized source category
- demo/review/openapi.yaml · Unsupported or unauthorized source category
- demo/review/scan.sarif · Unsupported or unauthorized source category

## CI-WRITE · demo/review/.github/workflows/test.yml:4

**HIGH** · high confidence · ScopeAudit

The workflow or job grants write-all token permissions.

**Suggested fix** Set explicit read permissions and grant individual write scopes only to jobs that need them.

**Evidence** ev-5b0cc9aa7055522aa650c8c6662cc28e · ScopeAudit/CI-WRITE

[github.workflow.permissions · GitHub Actions workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)

**Verification** github.job.permissions · Parse effective job permissions and compare with the owner&\#x27;s exact map. Every targeted job matches its declared permission map.

**passed** Effective job permissions match the approved map.

Fixed snapshot 9194882ee43f2f1d7dce370283e84742d7956c820caa93bfbab47bbb290d255e
 · vr-90360bc20d46c461fc4cec84f22a4896

**Triage** needs\_review · Check the proposed remedy against the job token scopes declared by the owner.

**Model interpretation** ollama/qwen2.5-coder:7b

The workflow or job grants write-all token permissions, which is a high-risk practice as it allows the job to perform any action on the repository, potentially leading to unauthorized changes or data breaches. (ev-5b0cc9aa7055522aa650c8c6662cc28e)

Restrict job permissions to the minimum necessary for the job to perform its tasks. For example, if the job only needs to read and write to specific directories, set the permissions accordingly. (ev-5b0cc9aa7055522aa650c8c6662cc28e)

## B501 · demo/review/app.py:4

**HIGH** · high confidence · Bandit, Semgrep

A request explicitly disables certificate verification.

**Suggested fix** Enable certificate verification and configure a trusted CA bundle.

**Related ASVS** v5.0.0-12.3.2

**Evidence** ev-ee0641e13fa9fa8c48e51929110fcb49 · Bandit/B501

**Evidence** ev-2bbfa3e4f4e3b64341322b7adfd3ae55 · Semgrep/py.requests.disable-verify

[ASVS-5.0.0-12.3.2 · OWASP ASVS](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

**Verification** python.requests.tls · Rescan and inspect the same Requests call in the fixed AST. A unique matching call uses certificate verification with a statically supported setting.

**passed** The matching Requests call uses certificate validation and both static scans passed at that site.

Fixed snapshot 6997eab4fd02c060e8148bb494519d46bcd37a6642718a1c8cedf0d783ae7154
 · vr-d93ed7311c14eecad043ed6f63a731ec

**Triage** assessed · The structured response cites the finding&\#x27;s evidence. Verification is recorded independently.

**Model interpretation** ollama/qwen2.5-coder:7b

The request explicitly disables certificate verification, which is a high-risk security issue. This can lead to man-in-the-middle attacks. (ev-ee0641e13fa9fa8c48e51929110fcb49, ev-2bbfa3e4f4e3b64341322b7adfd3ae55)

Enable certificate verification by removing the \`verify=False\` parameter or providing a path to a CA bundle. (ev-ee0641e13fa9fa8c48e51929110fcb49, ev-2bbfa3e4f4e3b64341322b7adfd3ae55)

## OSV-LOCK · demo/review/package-lock.json

**MEDIUM** · high confidence · OSV-Scanner

semver 7.5.1 matches GHSA-c2qf-rxjj-qqgw in the lockfile.

**Suggested fix** Update the dependency, regenerate the lock and test a compatible release. Documented fixes: 5.7.2, 6.3.1, 7.5.2.

**Evidence ID** semver/GHSA-c2qf-rxjj-qqgw

**Related ASVS** v5.0.0-15.2.1

**Evidence** ev-b123d34ca6acf19e7f157007eec56a7e · OSV-Scanner/GHSA-c2qf-rxjj-qqgw

[GHSA-c2qf-rxjj-qqgw · OSV offline database](https://osv.dev/vulnerability/GHSA-c2qf-rxjj-qqgw)

[ASVS-5.0.0-15.2.1 · ASVS mapping](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)

[GHSA-c2qf-rxjj-qqgw · OSV](https://osv.dev/vulnerability/GHSA-c2qf-rxjj-qqgw)

[GHSA-c2qf-rxjj-qqgw · GitHub Advisory Database](https://github.com/advisories/GHSA-c2qf-rxjj-qqgw)

[CVE-2022-25883 · Official CNA record](https://cveawg.mitre.org/api/cve/CVE-2022-25883)

**Verification** npm.lock.advisory · Compare the locked version with the advisory ranges and rescan the same lockfile. The same package instance is outside the affected ranges and the offline scanner confirms its version.

**passed** The locked instance is outside the advisory ranges and the same lockfile passed the targeted rescan.

Fixed snapshot 3754c43c9e1f5e46c8b0e594f368094b19e223b78a3ac22c135ed5392548ba4a
 · vr-5053e5a641459a941bf0f8391239ae11

**Triage** needs\_review · Check the model recommendation against the scanner evidence for semver 7.5.1 and GHSA-c2qf-rxjj-qqgw. Use the documented branch-specific fix and verify the updated lock.

**Model interpretation** ollama/qwen2.5-coder:7b

The semver package version 7.5.1 is affected by GHSA-c2qf-rxjj-qqgw, which has been fixed in versions 7.5.2 and later. The current lockfile specifies a locked version of semver that is outside the affected ranges, indicating that the vulnerability has been patched. (ev-b123d34ca6acf19e7f157007eec56a7e)

No action is required as the semver package version 7.5.1 is outside the affected ranges and is patched. The lockfile should be rescaned to confirm the version. (ev-b123d34ca6acf19e7f157007eec56a7e)

