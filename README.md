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
│   ├── reporter.py         # Terminal, JSON, and Markdown report generation
│   └── checks/
│       ├── __init__.py
│       └── system_info.py  # Starter check: OS, kernel, and user context
├── tests/
│   └── test_auditor.py     # Unit tests (python3 -m unittest)
├── 30_DAY_COMMIT_PLAN.md   # Daily 20-45 min tasks for authentic GitHub commits
└── README.md
```

---

## Quick Start

Run the CLI from inside the project directory:

```bash
python3 -m privesc_auditor.cli --format terminal
```

Generate a Markdown report:

```bash
python3 -m privesc_auditor.cli --format markdown --output sample-report.md
```

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```

---

## 30-Day Build Plan
Follow [`30_DAY_COMMIT_PLAN.md`](./30_DAY_COMMIT_PLAN.md) to add one focused feature, test, or improvement every day for 30 days.
