# 30-Day Daily Commit Plan — Linux PrivEsc & Hardening Auditor

Goal: Spend **20–45 minutes per day** implementing one small, real improvement, running `python3 -m unittest discover -s tests -v`, and making one clean Git commit.

---

## Week 1: Core Enumeration Modules
- **Day 1:** Initialize repository, project skeleton, `Finding` model, and `system_info` check (`Initial commit`).
- **Day 2:** Add `privesc_auditor/checks/permissions.py` to check permissions on `/etc/passwd`, `/etc/shadow`, and `/etc/sudoers`.
- **Day 3:** Add unit tests for `permissions.py` using `tempfile` mock files (no root needed).
- **Day 4:** Add `privesc_auditor/checks/path_hijack.py` to detect writable directories in `$PATH` or `.` in `$PATH`.
- **Day 5:** Add unit tests for `path_hijack.py` (testing safe vs. world-writable directories).
- **Day 6:** Add `--severity` filter flag to `cli.py` (e.g., `--severity high`).
- **Day 7:** Week 1 refactor & README update (document implemented checks and CLI flags).

## Week 2: Classic Linux PrivEsc Vectors
- **Day 8:** Add `privesc_auditor/checks/suid_sgid.py` to scan standard binary directories (`/usr/bin`, `/bin`, `/usr/local/bin`) for SUID/SGID binaries.
- **Day 9:** Add a curated GTFOBins-inspired watchlist (`KNOWN_RISKY_BINARIES`) inside `suid_sgid.py` to flag high-risk SUID binaries (`find`, `vim`, `python3`, `nmap`, `bash`, etc.).
- **Day 10:** Add unit tests for SUID binary classification logic.
- **Day 11:** Add `privesc_auditor/checks/cron_audit.py` to inspect `/etc/crontab` and `/etc/cron.d/` for writable scripts or relative paths.
- **Day 12:** Add unit tests for `cron_audit.py` using sample crontab strings.
- **Day 13:** Add `privesc_auditor/checks/capabilities.py` to run `getcap -r /usr/bin /bin 2>/dev/null` safely via `subprocess` with timeout handling.
- **Day 14:** Add unit tests mocking `subprocess.run` output for `capabilities.py`.

## Week 3: Sudo, Services & Credential Hygiene
- **Day 15:** Add `privesc_auditor/checks/sudo_audit.py` to inspect `sudo -n -l` (non-interactive) and flag `NOPASSWD` or risky entries.
- **Day 16:** Add unit tests mocking `sudo -n -l` output for `sudo_audit.py`.
- **Day 17:** Add `privesc_auditor/checks/ssh_audit.py` to inspect `~/.ssh` permissions and risky SSH daemon settings (`/etc/ssh/sshd_config` if readable).
- **Day 18:** Add unit tests for `ssh_audit.py`.
- **Day 19:** Add `privesc_auditor/checks/env_secrets.py` to flag suspicious secret-like environment variable names (`PASSWORD`, `TOKEN`, `SECRET`, `API_KEY`) without printing raw secret values (OPSEC-safe masking!).
- **Day 20:** Add unit tests verifying secret values are masked in `env_secrets.py`.
- **Day 21:** Week 3 code review: extract shared `run_command` helper in `privesc_auditor/utils.py`.

## Week 4: Reporting, Lab Validation & Portfolio Polish
- **Day 22:** Enhance `reporter.py` Markdown output with an **Executive Summary table** (counts by Critical/High/Medium/Low/Info).
- **Day 23:** Add **MITRE ATT&CK** technique links and remediation commands to every check.
- **Day 24:** Add `--quiet` and JSON `--output` file export tests in `tests/test_reporter.py`.
- **Day 25:** Add optional `--html` report export using a clean, self-contained HTML template.
- **Day 26:** Test the tool against a local VM (e.g., your `Metasploitable3` VM) and note false positives/edge cases.
- **Day 27:** Fix any edge cases discovered during VM testing (e.g., permission denied errors, missing binaries).
- **Day 28:** Save a sanitized `examples/sample-report.md` generated from your lab test.
- **Day 29:** Record a short terminal demo GIF (using `asciinema` or screenshot) and add it to `README.md`.
- **Day 30:** Final cleanup, update CV bullet points, and tag `v1.0.0` (`git tag v1.0.0`).
