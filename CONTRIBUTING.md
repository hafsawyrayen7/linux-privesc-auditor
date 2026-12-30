# Contributing

Contributions that add safe, zero-dependency Linux auditing checks or improve reporting are welcome.

## Adding a New Check Module
1. Create `privesc_auditor/checks/<module_name>.py` returning `list[Finding]`.
2. Use only Python's standard library and helpers from `privesc_auditor/utils.py`.
3. Map each `Finding` to a clear `Severity` and valid `mitre_id` (e.g. `T1548.001`).
4. Register the check in `REGISTERED_CHECKS` inside `privesc_auditor/checks/__init__.py`.
5. Add isolated `unittest` tests using `tempfile` or mock strings in `tests/` (never modify real system files during tests).
6. Run `make test` and confirm all tests pass before committing.
