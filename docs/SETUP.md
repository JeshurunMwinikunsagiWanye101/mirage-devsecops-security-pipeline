# Setup — DevSecOps Security Pipeline (P04)

## Prerequisites
Python 3.11+. Optional (for full local coverage): Docker with daemon running, Trivy.

## Install
```powershell
python -m pip install -r requirements.txt pytest ruff bandit pip-audit
```

## Run the sample app
```powershell
$env:PYTHONPATH="."
python -m uvicorn sample_app.main:app --host 127.0.0.1 --port 8000
# then: GET http://127.0.0.1:8000/health
```

## Run everything locally (the demonstration)
```powershell
python scripts/run_pipeline.py          # writes evidence/pipeline-report.{json,md}, evidence/sbom.cyclonedx.json
python scripts/demo_deploy_rollback.py  # writes evidence/rollback-transcript.txt
python -m pytest -q
```

## Container/Kubernetes (where available)
```bash
docker build -t mirage-sample-app:local .
docker compose up
kubectl apply -f k8s/   # only against a cluster you own/are authorised to use
```

## Configuration
Copy `.env.example` to `.env` if needed. No secrets are required for any local stage.
