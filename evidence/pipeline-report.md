# DevSecOps Pipeline Report (local run)

- Generated (UTC): 2026-12-25T01:18:35.986433+00:00
- Verdict: **PASS_WITH_SKIPS**

| Check | Status | Detail |
|---|---|---|
| unit-tests | PASS | exit=0; 12 passed, 1 warning in 0.66s |
| lint-ruff | PASS | exit=0; All checks passed! |
| sast-bandit | PASS | exit=0; (no output) |
| dependency-audit-pip-audit | PASS | exit=0; No known vulnerabilities found |
| secret-scan-local | PASS | 0 findings |
| k8s-manifest-validation | PASS | all manifests valid |
| sbom-generation | PASS | wrote sbom.cyclonedx.json |
| container-build-trivy | NOT_EXECUTED | Missing tool(s): trivy |

## Stage output (tails)

### unit-tests
```
............                                                             [100%]
============================== warnings summary ===============================
..\..\..\..\AppData\Local\Programs\Python\Python311\Lib\site-packages\fastapi\testclient.py:1
  C:\Users\ALIENWARE\AppData\Local\Programs\Python\Python311\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
12 passed, 1 warning in 0.66s
```

### lint-ruff
```
All checks passed!
```

### sast-bandit
```
(no output)
```

### dependency-audit-pip-audit
```
WARNING:venv:Actual environment location may have moved due to redirects, links or junctions.
  Requested location: "C:\Users\ALIENW~1\AppData\Local\Temp\tmpf0n6ol2_\Scripts\python.exe"
  Actual location:    "C:\Users\ALIENWARE\AppData\Local\Temp\tmpf0n6ol2_\Scripts\python.exe"
No known vulnerabilities found
```

### secret-scan-local
```
0 findings
```

### container-build-trivy
```
Container build/scan NOT executed locally. In GitHub Actions the docker-build and trivy jobs run these stages for real.
```

