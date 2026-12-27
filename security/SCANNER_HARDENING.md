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
- Trivy v0.77.0, official Docker Hub manifest; the HIGH/CRITICAL OS/library
  gate now explicitly includes findings without a reported fix
  (`--ignore-unfixed=false`). Both scanner exit and independent report gate
  must succeed. Aggregate summary distinguishes severe findings with a reported
  fix-version from those without one; lack of a fix is not clearance and a
  reported version is not a guarantee of an installable patch. Reported secret
  findings require review even if scanner exit were incorrectly successful.
  Raw JSON and scanner log remain on the disposable runner and are removed
  after validation; only aggregate counts/exit statuses are published. Scanner
  database updates remain enabled.
- OWASP ZAP v2.17.1, official GHCR manifest; preserve passive localhost health
  baseline and independently execute unauthenticated /mcp 401 assertion.
  Remove `-I`: any nonzero scanner exit, including warning exit, fails the gate.
  The independent report gate additionally rejects any reported risk-code 1,
  2 or 3 alert even if scanner exit is 0, and requires the exact loopback origin
  in the report. Require nonempty HTML and readable JSON. Raw HTML/JSON/log stay
  on the disposable runner; publish aggregate severity counts and exit status
  only. No active scan, real credentials or network provider.
  This remains a narrow unauthenticated health probe, not authenticated API DAST.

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
Policy change is intentionally stricter. Actual failed findings require independent
review and remediation or a separately approved, time-limited exact exception;
no blanket ignore flags or vulnerability suppression are introduced.

Official scanner semantics: 
- https://trivy.dev/docs/v0.77/guide/configuration/filtering/
- https://www.zaproxy.org/docs/docker/baseline-scan/
- https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/

No release attestation, deployment or private runner configuration is changed.
Synthetic checker tests do not establish scanner runtime behavior or real vulnerability counts.
