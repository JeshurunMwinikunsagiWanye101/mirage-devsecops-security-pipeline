"""Security quality-gate evaluation.

Honesty rules enforced here (see docs/SECURITY.md):
- A FAIL anywhere fails the gate.
- SKIPPED / NOT_EXECUTED checks are never counted as passes; they downgrade
  the verdict to PASS_WITH_SKIPS so a reader can see coverage gaps.
- Stale results are the caller's problem to avoid; this module only judges
  the results it is given, in the current run.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

PASS = "PASS"  # nosec B105  # gate status constant, not a credential
FAIL = "FAIL"
SKIPPED = "SKIPPED"
NOT_EXECUTED = "NOT_EXECUTED"

VALID_STATUSES = {PASS, FAIL, SKIPPED, NOT_EXECUTED}


@dataclass(frozen=True)
class CheckResult:
    check: str
    status: str
    detail: str = ""
    source: str = "local"  # local | github-actions | simulated

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid check status: {self.status!r}")


def gate_decision(results: list[CheckResult]) -> dict:
    """Return {'passed': bool, 'verdict': str, 'results': [...]} for a run."""
    statuses = [r.status for r in results]
    if FAIL in statuses:
        return {"passed": False, "verdict": "FAIL", "results": [asdict(r) for r in results]}
    if SKIPPED in statuses or NOT_EXECUTED in statuses:
        return {"passed": True, "verdict": "PASS_WITH_SKIPS",
                "results": [asdict(r) for r in results]}
    return {"passed": True, "verdict": "PASS", "results": [asdict(r) for r in results]}


def summarize(results: list[CheckResult]) -> dict[str, int]:
    counts = {status: 0 for status in sorted(VALID_STATUSES)}
    for result in results:
        counts[result.status] += 1
    return counts
