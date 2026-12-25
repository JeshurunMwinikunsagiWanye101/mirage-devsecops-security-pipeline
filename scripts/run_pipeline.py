"""Run the full local DevSecOps pipeline and write honest evidence.

Every stage actually executes (where the tool exists in this environment).
Stages that cannot run — Docker daemon down, Trivy absent — are recorded as
NOT_EXECUTED with the reason, never as PASS. Exit code is non-zero only when
the gate verdict is FAIL.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404  # argv-list execution of fixed local tools only
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pipeline.gate import FAIL, NOT_EXECUTED, PASS, CheckResult, gate_decision
from pipeline.manifests import validate_manifests
from pipeline.sbom import write_sbom
from pipeline.secretscan import scan_paths

EVIDENCE = ROOT / "evidence"


def run_cmd(argv: list[str], *, timeout: int = 600) -> tuple[int, str]:
    try:
        proc = subprocess.run(  # nosec B603  # no shell; argv built from internal constants
            argv, cwd=ROOT, capture_output=True, text=True, timeout=timeout, check=False,
            encoding="utf-8", errors="replace",
        )
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, str(exc)


def tail(text: str, lines: int = 6) -> str:
    return "\n".join(text.splitlines()[-lines:]) if text else "(no output)"


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    results: list[CheckResult] = []
    details: dict[str, str] = {}

    def record(check: str, argv: list[str], *, env: list[str] | None = None) -> None:
        env = env or []
        if env and not shutil.which(env[0]):
            results.append(CheckResult(check, NOT_EXECUTED, f"Tool not found: {env[0]}"))
            details[check] = f"NOT_EXECUTED: tool {env[0]} is not installed in this environment."
            return
        code, out = run_cmd(argv)
        details[check] = out
        results.append(CheckResult(
            check, PASS if code == 0 else FAIL,
            f"exit={code}; {tail(out, 1)}",
        ))

    py = sys.executable
    record("unit-tests", [py, "-m", "pytest", "-q"])
    record("lint-ruff", [py, "-m", "ruff", "check", "sample_app", "pipeline", "scripts", "tests"],
           env=["ruff"])
    record("sast-bandit", [py, "-m", "bandit", "-r", "sample_app", "pipeline", "scripts", "-q"],
           env=["bandit"])
    record("dependency-audit-pip-audit", [py, "-m", "pip_audit", "-r", "requirements.txt"],
           env=["pip-audit"])

    # Secret scan (local pattern scanner; Gitleaks runs in GitHub Actions)
    findings = scan_paths([ROOT / "sample_app", ROOT / "pipeline", ROOT / "scripts", ROOT / "k8s"])
    if findings:
        results.append(CheckResult("secret-scan-local", FAIL, f"{len(findings)} finding(s)"))
        details["secret-scan-local"] = json.dumps(findings, indent=2)
    else:
        results.append(CheckResult("secret-scan-local", PASS, "0 findings"))
        details["secret-scan-local"] = "0 findings"

    # Kubernetes manifest validation (static; no cluster required)
    problems = validate_manifests(ROOT / "k8s")
    if problems:
        results.append(CheckResult("k8s-manifest-validation", FAIL, "; ".join(problems)))
    else:
        results.append(CheckResult("k8s-manifest-validation", PASS, "all manifests valid"))

    # SBOM (always generatable offline from requirements.txt)
    sbom_path = write_sbom(ROOT / "requirements.txt", EVIDENCE / "sbom.cyclonedx.json")
    results.append(CheckResult("sbom-generation", PASS, f"wrote {sbom_path.name}"))

    # Container build + Trivy scan: attempted honestly, expected NOT_EXECUTED
    # in the authoring environment (Docker daemon down / Trivy absent).
    docker = shutil.which("docker")
    trivy = shutil.which("trivy")
    if docker and trivy:
        code, out = run_cmd([docker, "info"], timeout=30)
        details["container-build-trivy"] = out
        if code != 0:
            results.append(CheckResult("container-build-trivy", NOT_EXECUTED,
                                       "Docker daemon not reachable"))
        else:
            b_code, b_out = run_cmd([docker, "build", "-t", "mirage-sample-app:local", "."])
            details["container-build-trivy"] = b_out
            if b_code != 0:
                results.append(CheckResult("container-build-trivy", FAIL, "docker build failed"))
            else:
                t_code, t_out = run_cmd([trivy, "image", "--severity", "HIGH,CRITICAL",
                                         "--exit-code", "1", "mirage-sample-app:local"])
                details["container-build-trivy"] = t_out
                results.append(CheckResult(
                    "container-build-trivy", PASS if t_code == 0 else FAIL,
                    "Trivy HIGH/CRITICAL clean" if t_code == 0 else "Trivy findings"))
    else:
        missing = [n for n, p in (("docker", docker), ("trivy", trivy)) if not p]
        results.append(CheckResult("container-build-trivy", NOT_EXECUTED,
                                   f"Missing tool(s): {', '.join(missing)}"))
        details["container-build-trivy"] = (
            "Container build/scan NOT executed locally. In GitHub Actions the "
            "docker-build and trivy jobs run these stages for real."
        )

    decision = gate_decision(results)
    report = {
        "generated_utc": datetime.now(UTC).isoformat(),
        "environment": "local (authoring machine); GitHub Actions stages run separately in CI",
        "verdict": decision["verdict"],
        "passed": decision["passed"],
        "checks": decision["results"],
    }
    (EVIDENCE / "pipeline-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# DevSecOps Pipeline Report (local run)",
        "",
        f"- Generated (UTC): {report['generated_utc']}",
        f"- Verdict: **{decision['verdict']}**",
        "",
        "| Check | Status | Detail |",
        "|---|---|---|",
    ]
    for check in decision["results"]:
        lines.append(f"| {check['check']} | {check['status']} | {check['detail']} |")
    lines += ["", "## Stage output (tails)", ""]
    for name, out in details.items():
        lines.append(f"### {name}")
        lines.append("```")
        lines.append(tail(out, 15))
        lines.append("```")
        lines.append("")
    (EVIDENCE / "pipeline-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    (EVIDENCE / "test-results.txt").write_text(details.get("unit-tests", ""), encoding="utf-8")
    print(f"Pipeline verdict: {decision['verdict']} (passed={decision['passed']})")
    for check in decision["results"]:
        print(f"  {check['status']:<13} {check['check']}: {check['detail']}")
    return 0 if decision["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
