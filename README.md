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
│   ├── reporter.py         # Terminal, JSON, Markdown, HTML, and CSV reporting
│   ├── utils.py            # Safe command runner & permission helpers
│   └── checks/
│       ├── __init__.py
│       ├── account_audit.py # Check /etc/passwd for hashes & extra UID 0 users
│       ├── capabilities.py  # Scan binaries for elevated Linux capabilities
│       ├── container_nfs.py # Check docker/lxd groups and NFS no_root_squash
│       ├── cron_audit.py    # Check /etc/crontab & /etc/cron.d/* for PrivEsc risks
│       ├── defense_status.py # Summarize AppArmor / SELinux MAC status
│       ├── env_secrets.py   # Detect exposed secrets in env vars (masked)
│       ├── hosts_audit.py   # Check /etc/hosts permissions & custom mappings
│       ├── init_scripts.py  # Check writable /etc/rc.local and /etc/init.d/*
│       ├── interesting_files.py # Locate shell history and backup/key files
│       ├── ipc_sockets.py   # Detect writable tmux/screen/UNIX sockets
│       ├── kernel_hardening.py  # Check ASLR, dmesg_restrict, and ptrace_scope
│       ├── ld_preload_audit.py  # Check ld.so.preload & ld.so.conf* hijacking
│       ├── lib_hijack.py    # Check writable Python sys.path library dirs
│       ├── logrotate_audit.py # Check logrotate configs & writable log dirs
│       ├── mount_audit.py   # Audit /proc/mounts & /etc/fstab credentials
│       ├── network_services.py  # Enumerate localhost-only listening TCP ports
│       ├── os_release.py    # Identify Linux distro & release from os-release
│       ├── pam_nss_audit.py # Check /etc/pam.d/* & /etc/nsswitch.conf perms
│       ├── path_hijack.py   # Check $PATH for '.' or writable directories
│       ├── permissions.py   # Check sensitive file permissions (/etc/passwd, etc.)
│       ├── process_audit.py # Check UID 0 processes for writable binaries
│       ├── profile_audit.py # Check writable /etc/profile & /etc/profile.d/*
│       ├── scheduled_dirs.py # Check writable /etc/cron.{hourly,daily,...}
│       ├── screen_polkit.py # Audit pkexec SUID and Polkit rule directories
│       ├── ssh_audit.py     # Audit ~/.ssh key permissions and sshd_config
│       ├── sudo_audit.py    # Audit non-interactive sudo -n -l rules
│       ├── suid_sgid.py     # Scan binary folders for SUID/SGID & GTFOBins risks
│       ├── system_info.py   # Starter check: OS, kernel, and user context
│       ├── systemd_audit.py # Check writable systemd units & ExecStart targets
│       ├── tooling_check.py # Detect installed compilers & transfer tools
│       ├── web_configs.py   # Scan webroots for configs & writable scripts
│       └── writable_dirs.py # Flag world-writable dirs missing sticky bit
├── examples/
│   └── sample-report.md     # Example Markdown audit report output
├── tests/
│   ├── test_auditor.py      # Core, permissions, PATH, and SUID/SGID tests
│   ├── test_cron_and_caps.py # Utils, cron audit, and capabilities tests
│   ├── test_sudo_ssh_env.py # Sudo, SSH, env secrets, and HTML reporter tests
│   ├── test_systemd_nfs.py  # Systemd, container groups, and NFS export tests
│   ├── test_kernel_and_files.py # Kernel hardening, file hunter, and CLI tests
│   ├── test_network_and_cli.py  # /proc/net/tcp parsing and CLI option tests
│   ├── test_web_and_tooling.py  # Web config and tooling availability tests
│   ├── test_reporter_sorting.py # Report severity sorting tests
│   ├── test_hosts_and_dirs.py   # Hosts, writable dirs, and summary tests
│   ├── test_ld_and_mounts.py    # Dynamic linker and mount/fstab tests
│   ├── test_accounts_and_init.py # Account, init.d/rc.local, and Polkit tests
│   ├── test_mitre_links.py      # MITRE ATT&CK URL and report link tests
│   ├── test_ipc_lib_csv.py      # Socket, Python lib hijack, and CSV tests
│   ├── test_pam_proc_os.py      # PAM/NSS, root process, and os-release tests
│   ├── test_exclude_checks.py   # CLI --exclude-checks filtering tests
│   ├── test_logrotate_and_defense.py # Logrotate and MAC defense status tests
│   └── test_profiles_and_sched.py    # Shell profiles, cron dirs, and dedupe tests
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── Makefile
├── pyproject.toml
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
python3 -m privesc_auditor.cli --summary-only --dedupe
```

Generate a Markdown or HTML report:

```bash
python3 -m privesc_auditor.cli --format markdown --output sample-report.md
python3 -m privesc_auditor.cli --format html --output sample-report.html --quiet
python3 -m privesc_auditor.cli --format csv --output sample-report.csv --quiet
```

Run only specific check modules or fail CI on `HIGH`/`CRITICAL` findings:

```bash
python3 -m privesc_auditor.cli --checks suid_sgid,sudo_audit,network_services
python3 -m privesc_auditor.cli --exclude-checks suid_sgid,network_services
python3 -m privesc_auditor.cli --severity high --fail-on-high
```

Optional editable install (`privesc-auditor` command):

```bash
pip install -e .
```

List all registered check modules:

```bash
python3 -m privesc_auditor.cli --list-checks
```

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```

Or use the included `Makefile` shortcuts (`make test`, `make high`, `make report`).

See [examples/sample-report.md](./examples/sample-report.md) for a sample Markdown report generated by the tool.
