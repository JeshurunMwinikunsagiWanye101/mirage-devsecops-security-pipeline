# Architecture — DevSecOps Security Pipeline (P04)

```mermaid
flowchart LR
    DEV[Developer commit] --> CI{GitHub Actions}
    DEV --> LOCAL[Local runner<br/>scripts/run_pipeline.py]
    CI --> LINT[Ruff lint]
    CI --> TEST[pytest]
    CI --> SAST[Bandit SAST]
    CI --> DEPAUDIT[pip-audit]
    CI --> SECRET[Gitleaks]
    CI --> SBOM[CycloneDX SBOM]
    CI --> BUILD[Docker build]
    BUILD --> TRIVY[Trivy scan<br/>HIGH/CRITICAL gate]
    CI --> K8SVAL[Manifest validation]
    LOCAL --> LINT & TEST & SAST & DEPAUDIT & SBOM & K8SVAL
    LINT & TEST & SAST & DEPAUDIT & SECRET & SBOM & TRIVY & K8SVAL --> GATE{Security gate}
    GATE -- FAIL --> BLOCK[Promotion blocked]
    GATE -- PASS --> DEPLOY[Deploy / rollback demo]
    SBOM --> ART[Artifact: sbom.cyclonedx.json]
```

## Components
| Component | Responsibility |
|---|---|
| `sample_app/` | FastAPI workload under test (health + items CRUD, security headers) |
| `pipeline/gate.py` | Gate semantics (FAIL dominates; skips ≠ pass) |
| `pipeline/sbom.py` | CycloneDX 1.5 SBOM from `requirements.txt` |
| `pipeline/manifests.py` | Static K8s validation (replicas, limits, non-root, probes via Service) |
| `pipeline/secretscan.py` | Local pattern secret scan (never echoes secrets); Gitleaks in CI |
| `scripts/run_pipeline.py` | Local end-to-end runner writing evidence reports |
| `scripts/demo_deploy_rollback.py` | Filesystem release simulation: refused v2 + rollback to v1 |
| `.github/workflows/security-pipeline.yml` | CI stages incl. container build + Trivy |

## Trust boundaries
- CI has no production credentials; the pipeline only builds/scans artifacts.
- The sample app holds no secrets and stores data in memory only.
- Local runs never contact external scanners except pip-audit's vulnerability DB lookup.

## Local vs CI honesty
Local authoring environment: Docker daemon not running and Trivy not installed, so container stages report `NOT_EXECUTED`. In GitHub Actions the same stages execute for real. See `evidence/pipeline-report.md` for the exact local verdict.
