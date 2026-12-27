# Scanner hardening (public CI only)
This preserves the existing hosted CI and security job topology. Scanner executable
images now use exact Linux/amd64 manifests; future versions require a separately
reviewed digest update. Vulnerability databases, Semgrep registry rules and the
CodeQL bundle selected by its existing action are not thereby frozen; this is not
a fully reproducible security result.

- Gitleaks v8.30.1, official GHCR manifest; repository history scanned with redaction.
- Semgrep v1.190.0, official Docker Hub manifest; the existing Rust and secrets
  registry rules remain dynamic; strict errors and findings fail the job.
- CodeQL: existing pinned action/build/analysis/upload preserved. The local SARIF
  gate rejects missing/malformed output or any reported findings, independent of
  successful execution/upload. This does not claim zero undiscovered defects.
- Syft v1.58.0, official Docker Hub manifest; require non-empty CycloneDX component
  inventory and fail upload on missing file. This is inventory, not vulnerability clearance.
- Trivy v0.77.0, official Docker Hub manifest; existing HIGH/CRITICAL OS/library
  and ignore-unfixed policy unchanged. This means unfixed vulnerabilities are
  **not** cleared. Require a real result list and fail on reported gate findings
  or the scanner's nonzero exit; only counts are uploaded, since raw results
  could contain sensitive snippets. Database updates remain enabled. Separately
  compare full unfixed/fixed findings on exact synthetic image digests before
  proposing stricter severity policy.
- OWASP ZAP v2.17.1, official GHCR manifest; preserve passive localhost health
  baseline and unauthenticated /mcp 401 assertion, existing -I warning behavior,
  require readable HTML and JSON reports. No active scan, real credentials or
  network provider; warnings are reported, not automatically treated as failures.

Next separately scoped DAST candidate: run a synthetic in-process provider/mock
backend, bind only loopback, use an ephemeral test bearer, test authenticated
initialize/ping/list and a harmless fixture-only read call; include invalid
bearer, cross-origin/host rejection, malformed JSON-RPC, unsupported method,
bounded body and timeout checks. Deny external egress; never call a real
provider, device, endpoint or production account. Report authenticated fixture
coverage separately from passive ZAP health scanning.

Official release/registry evidence:
- https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1
- https://hub.docker.com/v2/repositories/semgrep/semgrep/tags/1.190.0
- https://github.com/anchore/syft/releases/tag/v1.58.0
- https://hub.docker.com/v2/repositories/anchore/syft/tags/v1.58.0
- https://github.com/aquasecurity/trivy/releases/tag/v0.77.0
- https://hub.docker.com/v2/repositories/aquasec/trivy/tags/0.77.0
- https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1
- https://hub.docker.com/v2/repositories/zaproxy/zap-stable/tags/2.17.1
- https://github.com/github/codeql-action/blob/107d1bed955603d0450c957e04541fd3660ec063/analyze/action.yml

Run synthetic checker tests:
```sh
python3 -m unittest discover -s security -p test_check_reports.py
```
No release attestation, deployment or private runner configuration is changed.
