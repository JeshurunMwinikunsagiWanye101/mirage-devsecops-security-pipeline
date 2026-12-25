# Limitations & Future Improvements — P04

## Limitations (verified in the build environment)
- Docker daemon was not running and Trivy was not installed during authoring, so `docker build` + Trivy stages are recorded as NOT_EXECUTED locally; they execute in GitHub Actions. The committed `evidence/pipeline-report.md` shows the exact local verdict.
- No Kubernetes cluster was available; manifests are statically validated only. The deploy/rollback demo is a labelled local filesystem simulation, not a cluster rollout.
- pip-audit requires network access to its vulnerability database for complete results.
- The local secret scanner is regex-based and complements, but does not replace, Gitleaks.

## Future improvements
- Add image signing (cosign) and SLSA provenance artifacts in CI.
- Deploy to an ephemeral review namespace per PR with smoke tests.
- Fail the SBOM stage if a new dependency appears without a lockfile update.
- Add DAST (e.g. OWASP ZAP baseline) against a locally started instance.
