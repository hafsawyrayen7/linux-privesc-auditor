# Changelog

All notable additions to **Linux PrivEsc & Hardening Auditor** are documented in this file.

## [0.1.0] - Active Development
### Added
- **Core & CLI:** Zero-dependency `argparse` CLI with `--format` (`terminal`, `json`, `markdown`, `html`, `csv`), `--severity`, `--checks`, `--exclude-checks`, `--list-checks`, `--summary-only`, `--fail-on-high`, `--output`, and `--quiet`.
- **MITRE ATT&CK Reporting:** Severity-sorted findings with `Finding.mitre_url` hyperlinks and JSON `severity_counts`.
- **Audit Modules:**
  - Host/OS context (`system_info`, `os_release`, `defense_status`)
  - File & directory permissions (`permissions`, `writable_dirs`, `interesting_files`, `web_configs`)
  - Execution & privilege vectors (`path_hijack`, `suid_sgid`, `capabilities`, `sudo_audit`, `cron_audit`, `systemd_audit`, `init_scripts`, `logrotate_audit`)
  - Linker, libraries & processes (`ld_preload_audit`, `lib_hijack`, `process_audit`, `ipc_sockets`, `screen_polkit`)
  - Network, mounts, SSH & accounts (`network_services`, `hosts_audit`, `mount_audit`, `ssh_audit`, `account_audit`, `pam_nss_audit`, `container_nfs`, `env_secrets`, `kernel_hardening`, `tooling_check`)
- **Packaging & Tooling:** `pyproject.toml`, `Makefile`, `LICENSE`, `CONTRIBUTING.md`, and `unittest` suite.
