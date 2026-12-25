# Design — Advanced DevSecOps Security Pipeline (P04)

## Problem
Teams routinely bolt security checks onto delivery at the end, or skip them under deadline pressure. This project demonstrates shifting security left: every change automatically passes lint, tests, SAST, dependency audit, secret scan, container scan, SBOM generation, and manifest validation — and a failed gate actually blocks promotion.

## Intended users
- Developers who need fast, honest feedback on a change.
- Security engineers who need auditable evidence per build.
- Reviewers/recruiters assessing DevSecOps competence.

## Functional requirements
1. Sample application (`sample_app`) with validated CRUD API and security headers.
2. Local pipeline runner (`scripts/run_pipeline.py`) executing: pytest, Ruff, Bandit, pip-audit, local secret scan, Kubernetes manifest validation, CycloneDX SBOM generation, and (where tools exist) Docker build + Trivy scan.
3. Security gate semantics: FAIL dominates; SKIPPED/NOT_EXECUTED never counted as PASS (`PASS_WITH_SKIPS` verdict).
4. GitHub Actions workflow mirroring the same stages in CI (Gitleaks, Trivy, artifact upload).
5. Kubernetes manifests passing static validation (non-root, resource limits, probes).
6. Local deploy/rollback demonstration showing a failed gate refused promotion and rollback to last known-good.

## Non-functional requirements
- Reproducible locally with no paid services; Docker/Trivy optional locally, enforced in CI.
- Honest reporting: missing tools recorded as NOT_EXECUTED, never hidden.
- Secrets never printed by the scanner (family + location only).

## Dependencies
Python 3.11, FastAPI, Uvicorn, Pydantic, PyYAML; dev tools pytest, ruff, bandit, pip-audit. Docker/Kubernetes optional for local runs.

## Security requirements
- No secrets in code or repo; `.env.example` placeholders only.
- Container runs as non-root, read-only rootfs, dropped capabilities (Dockerfile + manifests).
- API responses never leak stack traces.

## Acceptance criteria
- `python scripts/run_pipeline.py` executes real stages and writes `evidence/pipeline-report.{json,md}`, `evidence/sbom.cyclonedx.json`, `evidence/test-results.txt`.
- `python scripts/demo_deploy_rollback.py` demonstrates refused promotion + rollback.
- `python -m pytest -q` passes; ruff and bandit clean.
- Workflow YAML is valid and every stage maps to a local equivalent or is labelled CI-only.
