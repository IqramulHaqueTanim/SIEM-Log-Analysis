# SOC Incident Reports

This directory contains Tier 1 SOC incident reports documenting the investigation, impact assessment, and remediation of the five alerts triggered in Splunk Enterprise.

| Incident ID | Title | Affected Host | Alerts Triggered | Severity | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [INC-01](incident-01-linux-recon-bruteforce.md) | Network Port Scan and SSH Brute-Force | `siem-server` (`192.168.236.30`) | `SOC-01`, `SOC-02` | High | Closed |
| [INC-02](incident-02-windows-persistence.md) | Encoded PowerShell and Local Persistence | `DESKTOP-56N78RC` (`192.168.236.31`) | `SOC-03`, `SOC-04`, `SOC-05` | High | Closed |
