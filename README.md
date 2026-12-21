# Linux PrivEsc & Hardening Auditor

A lightweight, zero-dependency Python 3 security auditing tool that enumerates common Linux privilege escalation vectors, maps findings to **MITRE ATT&CK**, and generates client-ready **Markdown** and **JSON** remediation reports.

> **Authorized Use Only:** This tool is built strictly for educational research, defensive hardening, and authorized penetration testing labs (such as local VMs like Metasploitable, HackTheBox, or TryHackMe). Never run security enumeration tools on systems without explicit written authorization.

---

## Why This Project Stands Out
- **Zero third-party dependencies:** Uses only Python's standard library so it can run on minimal Linux hosts without `pip`.
- **MITRE ATT&CK mapped:** Every finding links to the relevant technique (e.g., `T1548.001`, `T1053.003`).
- **Actionable reporting:** Produces both a terminal summary and a structured Markdown report with remediation steps—mirroring real-world pentest deliverables.

---

## Project Structure

```text
01-linux-privesc-auditor/
├── privesc_auditor/
│   ├── __init__.py
│   ├── cli.py              # CLI entry point (argparse)
│   ├── models.py           # Finding dataclass & severity levels
│   ├── reporter.py         # Terminal, JSON, Markdown, and HTML report generation
│   ├── utils.py            # Safe command runner & permission helpers
│   └── checks/
│       ├── __init__.py
│       ├── capabilities.py # Scan binaries for elevated Linux capabilities
│       ├── cron_audit.py   # Check /etc/crontab & /etc/cron.d/* for PrivEsc risks
│       ├── env_secrets.py  # Detect exposed secrets in env vars (masked)
│       ├── path_hijack.py  # Check $PATH for '.' or writable directories
│       ├── permissions.py  # Check sensitive file permissions (/etc/passwd, etc.)
│       ├── ssh_audit.py    # Audit ~/.ssh key permissions and sshd_config
│       ├── sudo_audit.py   # Audit non-interactive sudo -n -l rules
│       ├── suid_sgid.py    # Scan binary folders for SUID/SGID & GTFOBins risks
│       └── system_info.py  # Starter check: OS, kernel, and user context
├── tests/
│   ├── test_auditor.py     # Core, permissions, PATH, and SUID/SGID tests
│   ├── test_cron_and_caps.py # Utils, cron audit, and capabilities tests
│   └── test_sudo_ssh_env.py # Sudo, SSH, env secrets, and HTML reporter tests
└── README.md
```

---

## Quick Start

Run the CLI from inside the project directory:

```bash
python3 -m privesc_auditor.cli --format terminal
```

Show only `HIGH` and `CRITICAL` findings:

```bash
python3 -m privesc_auditor.cli --format terminal --severity high
```

Generate a Markdown or HTML report:

```bash
python3 -m privesc_auditor.cli --format markdown --output sample-report.md
python3 -m privesc_auditor.cli --format html --output sample-report.html --quiet
```

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```
