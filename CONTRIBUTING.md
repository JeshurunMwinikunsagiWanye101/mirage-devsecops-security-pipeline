# Contributing

1. Fork, create a feature branch, and keep changes focused.
2. Run `python -m pytest -q`, `ruff check sample_app pipeline scripts tests`, and `bandit -r sample_app pipeline scripts -q` before opening a PR.
3. Run `python scripts/run_pipeline.py` and attach the resulting verdict honestly — a FAIL or PASS_WITH_SKIPS must be reported as-is, never edited into a PASS.
4. Add tests for new behaviour; never commit secrets or a real `.env`.
