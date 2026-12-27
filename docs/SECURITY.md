# Security — DevSecOps Security Pipeline (P04)

## Controls demonstrated
- **SAST:** Bandit over application and pipeline code.
- **Dependency scanning:** pip-audit against requirements.txt; Trivy image scan in CI (HIGH/CRITICAL = gate FAIL).
- **Secret scanning:** Gitleaks in CI; local pattern scanner (`pipeline/secretscan.py`) that reports family/location only and never echoes matched material.
- **SBOM:** CycloneDX generated fresh each run from declared dependencies.
- **Container hardening:** non-root user, read-only rootfs (compose), dropped capabilities, healthcheck; same posture encoded in `k8s/deployment.yaml` (`runAsNonRoot`, `allowPrivilegeEscalation: false`, limits).
- **API hardening:** strict Pydantic validation, security headers, generic 500 responses (no stack traces).
- **Gate integrity:** FAIL dominates; skipped/not-executed checks downgrade the verdict to `PASS_WITH_SKIPS` and are listed explicitly. A skipped check is never reported as passed.

## Authorised use
All scanning targets only this repository's code, its own container image, and its own manifests. No external systems are scanned.

## Known honesty constraints
- Locally, Docker daemon unavailable + Trivy absent ⇒ container stages are `NOT_EXECUTED` (see evidence). CI runs them for real.
- The local secret scanner is pattern-based; Gitleaks (CI) is the authoritative check.
- Trivy gate policy (CI): fails on HIGH/CRITICAL findings **with published fixes** (`--ignore-unfixed`); unfixed base-OS findings remain visible in output. One scoped exception is documented in `.trivyignore` (CVE-2025-47273: base-image ensurepip-layer setuptools 70.3.0 artifact, deleted in the final filesystem; runtime uses setuptools ≥ 78.1.1 — verified by CI log analysis).

## Re-verification 2026-12-27 (local Docker + Trivy image)

Image rebuilt locally and scanned via exported tar with aquasec/trivy: without .trivyignore exactly 1 fixable HIGH remains (CVE-2025-47273, setuptools 70.3.0 ensurepip layer artifact; runtime setuptools 84.2.1); with the scoped ignore file the scan is clean (exit 0). The exception therefore remains necessary, narrow (single CVE), and justified; review it whenever the base image changes.

