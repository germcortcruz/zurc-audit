# Engineering Guardrails

- Keep all CLI and simulation scripts zero-dependency: Python 3.9+ standard library only. Do not add third-party packages.
- Never use `shell=True` in subprocess calls. Pass commands as argument lists to prevent command injection.
- Use `tempfile.TemporaryDirectory` for temporary directories so they are cleaned up automatically on exit, including failures.
- Verification checklist: run `python3 fleet_sim.py --dry-run` and confirm all three fleet simulation checks pass.
- Before merging any change to `zurc_audit.py` into `main`, run both `python3 shadow_benchmark.py` and `python3 saboteur_gate_sim.py`; both must pass.
