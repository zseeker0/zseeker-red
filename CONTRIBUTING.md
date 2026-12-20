# Contributing

1. Fork and branch from `main` (`feat/...`, `fix/...`).
2. `pip install -e ".[dev]"`
3. Add/adjust tests for parser or module changes.
4. Run:
   ```bash
   ruff check .
   pytest -q
   ```
5. Open a PR.

Guidelines:
- Keep runtime stdlib-only.
- Prefer Kali/system tools; do not vendor heavy binaries.
- Never commit payload binaries, loot, keys, or `out/`.
- New external tool -> add to `deps.py`, `scripts/install.sh`, and README.
