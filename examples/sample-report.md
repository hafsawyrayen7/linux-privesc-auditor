# Linux Privilege Escalation & Hardening Audit Report

**Generated:** 2026-12-22 18:15 UTC  
**Total Findings:** 4

## Severity Summary

| Severity | Count |
| :--- | :---: |
| CRITICAL | 2 |
| HIGH | 1 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 1 |

## Detailed Findings

### [CRITICAL] SUDO-002: High-risk NOPASSWD sudo privilege detected
- **MITRE ATT&CK:** `T1548.003`
- **Description:** Current user can run ALL or a GTFOBins-capable binary via sudo without a password.
- **Evidence:** `sudo_rule=(ALL) NOPASSWD: /usr/bin/find`
- **Remediation:** Remove NOPASSWD or restrict sudoers to specific non-interactive commands.

### [CRITICAL] CRON-001: Writable script referenced in cron: /opt/scripts/backup.sh
- **MITRE ATT&CK:** `T1053.003`
- **Description:** A scheduled cron job executes a script that the current user can modify. Editing it allows arbitrary command execution as the cron job owner.
- **Evidence:** `source=/etc/crontab, script=/opt/scripts/backup.sh, command=/opt/scripts/backup.sh`
- **Remediation:** Restrict write permissions on /opt/scripts/backup.sh to root only (chmod 700 /opt/scripts/backup.sh).

### [HIGH] SUID-001: High-risk SUID binary: /usr/bin/vim.basic
- **MITRE ATT&CK:** `T1548.001`
- **Description:** 'vim.basic' has the SUID bit set and is known to allow privilege escalation or arbitrary file access (GTFOBins).
- **Evidence:** `path=/usr/bin/vim.basic, mode=0o4755, bits=SUID`
- **Remediation:** Remove the SUID bit if not required: chmod u-s /usr/bin/vim.basic

### [INFO] SYS-001: Host & Execution Context Summary
- **MITRE ATT&CK:** `T1082`
- **Description:** Baseline OS, kernel version, and current user privilege context. Pentesters use this to evaluate kernel exploit applicability and user scope.
- **Evidence:** `host=lab-target-01, user=www-data (uid=33, gid=33), kernel=5.15.0-generic, arch=x86_64`
- **Remediation:** Keep the Linux kernel patched and follow the principle of least privilege.
