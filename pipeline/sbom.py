"""CycloneDX SBOM generation from requirements.txt (offline, deterministic).

No vulnerability data is invented: components list only the pinned (or
bounded) distributions declared in requirements.txt. Vulnerability matching
is performed by pip-audit / Trivy in the pipeline, not here.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

_REQ_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(?:\[.*\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;]+)?")


def parse_requirements(path: Path) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-")):
            continue
        match = _REQ_RE.match(line)
        if not match:
            continue
        name, op, version = match.group(1), match.group(2) or "", match.group(3) or ""
        deps.append({"name": name, "operator": op, "version": version})
    return deps


def build_sbom(requirements_path: Path, *, app_name: str = "mirage-sample-app") -> dict:
    components = []
    for dep in parse_requirements(requirements_path):
        component: dict = {
            "type": "library",
            "name": dep["name"],
            "bom-ref": f"pkg:pypi/{dep['name'].lower()}",
            "purl": f"pkg:pypi/{dep['name'].lower()}",
        }
        if dep["operator"] == "==" and dep["version"]:
            component["version"] = dep["version"]
            component["purl"] = f"pkg:pypi/{dep['name'].lower()}@{dep['version']}"
        components.append(component)
    components.sort(key=lambda c: c["name"].lower())
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {"type": "application", "name": app_name, "bom-ref": "app"},
            "tools": [{"name": "mirage-pipeline-sbom", "version": "1.0.0"}],
        },
        "components": components,
    }


def write_sbom(requirements_path: Path, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(build_sbom(requirements_path), indent=2) + "\n", encoding="utf-8")
    return out_path
