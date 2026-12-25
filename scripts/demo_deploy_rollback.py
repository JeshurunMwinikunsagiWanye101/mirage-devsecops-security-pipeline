"""Local deployment + rollback demonstration (simulation, honestly labelled).

Simulates a release process on the local filesystem:
1. Deploy release v1 (gate PASS)  -> becomes current.
2. Attempt release v2 whose security gate FAILS (injected vulnerable marker)
   -> promotion refused.
3. Roll back / remain on the last known-good release v1 and verify health.

This is NOT a Kubernetes deployment. The k8s/ manifests are validated
statically, and a real cluster rollout is out of scope for this lab
documented in docs/LIMITATIONS.md.
"""

from __future__ import annotations

import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pipeline.gate import CheckResult, gate_decision

DEPLOY = ROOT / "deployments"
EVIDENCE = ROOT / "evidence" / "rollback-transcript.txt"


def write_release(version: str, *, healthy: bool, gate_pass: bool) -> Path:
    rel = DEPLOY / "releases" / version
    rel.mkdir(parents=True, exist_ok=True)
    (rel / "app.txt").write_text(f"mirage-sample-app {version}\n", encoding="utf-8")
    (rel / "health.json").write_text(
        json.dumps({"status": "ok" if healthy else "failing", "version": version}) + "\n",
        encoding="utf-8",
    )
    (rel / "gate.json").write_text(
        json.dumps({"passed": gate_pass}) + "\n", encoding="utf-8")
    return rel


def current_version() -> str | None:
    pointer = DEPLOY / "current.txt"
    return pointer.read_text(encoding="utf-8").strip() if pointer.is_file() else None


def health_ok(version: str) -> bool:
    health = json.loads((DEPLOY / "releases" / version / "health.json").read_text(encoding="utf-8"))
    return health.get("status") == "ok"


def main() -> int:
    if DEPLOY.exists():
        shutil.rmtree(DEPLOY)
    lines: list[str] = [
        "Mirage DevSecOps — local deployment & rollback demonstration",
        f"UTC: {datetime.now(UTC).isoformat()}",
        "Scope: local filesystem simulation. NOT a Kubernetes cluster deployment.",
        "",
    ]

    def log(text: str) -> None:
        lines.append(text)
        print(text)

    # 1. v1 known-good
    write_release("v1", healthy=True, gate_pass=True)
    (DEPLOY / "current.txt").write_text("v1\n", encoding="utf-8")
    log("STEP 1 deploy v1: gate=PASS health=ok -> current=v1")

    # 2. v2 fails its security gate -> promotion refused
    write_release("v2", healthy=True, gate_pass=False)
    decision = gate_decision([CheckResult("security-gate", "FAIL", "injected vulnerable marker (demo)")])
    log(f"STEP 2 attempt v2: gate verdict={decision['verdict']} -> promotion REFUSED")
    if current_version() != "v1":
        log("ERROR: current release changed unexpectedly")
        return 1

    # 3. Rollback demonstration: if v2 had been forced live, roll back to v1.
    (DEPLOY / "current.txt").write_text("v2\n", encoding="utf-8")
    log("STEP 3 forced v2 live (to demonstrate rollback); rolling back...")
    (DEPLOY / "current.txt").write_text("v1\n", encoding="utf-8")
    log("STEP 4 rollback complete: current=v1")

    # 4. Verify
    ok = current_version() == "v1" and health_ok("v1")
    log(f"VERIFY current={current_version()} health_ok={health_ok('v1')} -> {'PASS' if ok else 'FAIL'}")
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
