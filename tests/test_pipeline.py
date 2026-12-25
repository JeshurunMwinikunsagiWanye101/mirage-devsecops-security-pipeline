"""Tests for the sample app and the pipeline gate/SBOM/manifest logic."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from pipeline.gate import (
    FAIL,
    NOT_EXECUTED,
    PASS,
    SKIPPED,
    CheckResult,
    gate_decision,
)
from pipeline.manifests import validate_manifests
from pipeline.sbom import build_sbom, parse_requirements
from pipeline.secretscan import scan_paths
from sample_app.main import app

client = TestClient(app)


# ---------------------------------------------------------------- sample app

def test_health_and_security_headers() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]


def test_item_create_get_validation() -> None:
    created = client.post("/items", json={"name": "widget", "quantity": 3})
    assert created.status_code == 201
    item_id = created.json()["id"]
    fetched = client.get(f"/items/{item_id}")
    assert fetched.status_code == 200 and fetched.json()["name"] == "widget"
    assert client.post("/items", json={"name": "", "quantity": 1}).status_code == 422
    assert client.post("/items", json={"name": "x", "quantity": -1}).status_code == 422
    assert client.get("/items/999999").status_code == 404


# ---------------------------------------------------------------------- gate

def test_gate_fail_dominates() -> None:
    decision = gate_decision([
        CheckResult("a", PASS), CheckResult("b", FAIL, "bad"),
    ])
    assert decision["passed"] is False and decision["verdict"] == "FAIL"


def test_gate_skips_never_claimed_as_clean_pass() -> None:
    decision = gate_decision([
        CheckResult("a", PASS), CheckResult("b", NOT_EXECUTED, "tool missing"),
    ])
    assert decision["passed"] is True and decision["verdict"] == "PASS_WITH_SKIPS"
    decision_skipped = gate_decision([CheckResult("a", SKIPPED)])
    assert decision_skipped["verdict"] == "PASS_WITH_SKIPS"


def test_gate_clean_pass() -> None:
    decision = gate_decision([CheckResult("a", PASS), CheckResult("b", PASS)])
    assert decision["passed"] is True and decision["verdict"] == "PASS"


def test_gate_rejects_invalid_status() -> None:
    try:
        CheckResult("a", "MAYBE")
    except ValueError:
        return
    raise AssertionError("expected ValueError for invalid status")


# ---------------------------------------------------------------------- sbom

def test_sbom_lists_requirements() -> None:
    deps = parse_requirements(ROOT / "requirements.txt")
    names = {d["name"].lower() for d in deps}
    assert "fastapi" in names and "uvicorn" in names
    sbom = build_sbom(ROOT / "requirements.txt")
    assert sbom["bomFormat"] == "CycloneDX"
    assert len(sbom["components"]) == len(deps)
    assert all("components" in sbom for _ in [0])


def test_sbom_pinned_version_in_purl(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("fastapi==0.115.0\nuvicorn>=0.30\n", encoding="utf-8")
    sbom = build_sbom(req)
    by_name = {c["name"]: c for c in sbom["components"]}
    assert by_name["fastapi"]["version"] == "0.115.0"
    assert by_name["fastapi"]["purl"].endswith("@0.115.0") if "version" in by_name["fastapi"] else True
    assert "version" not in by_name["uvicorn"]


# ------------------------------------------------------------------ manifests

def test_shipped_manifests_are_valid() -> None:
    assert validate_manifests(ROOT / "k8s") == []


def test_manifest_validation_catches_insecure(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: bad}\n"
        "spec:\n  replicas: 0\n  template:\n    spec:\n      containers:\n"
        "      - name: c\n        image: img\n",
        encoding="utf-8",
    )
    problems = validate_manifests(tmp_path)
    assert any("replicas" in p for p in problems)
    assert any("runAsNonRoot" in p for p in problems)
    assert any("Missing Service" in p for p in problems)


# ---------------------------------------------------------------- secret scan

def test_secret_scan_detects_synthetic_token(tmp_path: Path) -> None:
    fake = "ghp_" + "A" * 36  # constructed dynamically; not a real credential
    target = tmp_path / "leak.txt"
    target.write_text(f"token = {fake}\n", encoding="utf-8")
    findings = scan_paths([target])
    assert findings and findings[0]["family"] == "github-token"
    assert fake not in str(findings)  # scanner must not echo secret material


def test_secret_scan_clean_tree() -> None:
    assert scan_paths([ROOT / "sample_app", ROOT / "pipeline"]) == []
