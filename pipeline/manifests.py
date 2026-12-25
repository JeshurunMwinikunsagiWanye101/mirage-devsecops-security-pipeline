"""Static Kubernetes manifest validation (no cluster required)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_manifests(manifest_dir: Path) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for path in sorted(manifest_dir.glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(doc, dict):
                doc["_file"] = str(path)
                docs.append(doc)
    return docs


def validate_manifests(manifest_dir: Path) -> list[str]:
    """Return a list of validation problems (empty == valid)."""
    problems: list[str] = []
    docs = load_manifests(manifest_dir)
    if not docs:
        return [f"No manifests found in {manifest_dir}"]
    kinds = {d.get("kind") for d in docs}
    if "Deployment" not in kinds:
        problems.append("Missing Deployment manifest")
    if "Service" not in kinds:
        problems.append("Missing Service manifest")
    for doc in docs:
        kind = doc.get("kind", "?")
        src = Path(doc.get("_file", "?")).name
        spec = doc.get("spec") or {}
        if kind == "Deployment":
            replicas = spec.get("replicas")
            if not isinstance(replicas, int) or replicas < 1:
                problems.append(f"{src}: Deployment replicas must be >= 1")
            template = ((spec.get("template") or {}).get("spec") or {})
            for container in template.get("containers") or []:
                name = container.get("name", "?")
                if not container.get("image"):
                    problems.append(f"{src}: container {name} has no image")
                limits = ((container.get("resources") or {}).get("limits") or {})
                if not limits:
                    problems.append(f"{src}: container {name} has no resource limits")
                sc = container.get("securityContext") or {}
                if sc.get("runAsNonRoot") is not True:
                    problems.append(f"{src}: container {name} must set runAsNonRoot: true")
                if sc.get("allowPrivilegeEscalation") is not False:
                    problems.append(f"{src}: container {name} must set allowPrivilegeEscalation: false")
        if kind == "Service":
            ports = spec.get("ports") or []
            if not ports:
                problems.append(f"{src}: Service has no ports")
    return problems
