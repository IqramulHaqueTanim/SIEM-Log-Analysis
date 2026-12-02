# SIEM Log Analysis and Alert Tuning

A home SIEM lab built with Splunk Enterprise to practice log ingestion, detection engineering, alert tuning, and Tier 1 SOC incident triage across Linux and Windows endpoints.

**Status:** Completed

## Lab Architecture

| Hostname / Role | OS | IP Address | Function / Log Sources |
| :--- | :--- | :--- | :--- |
| `siem-server` (SIEM & Linux Target) | Ubuntu Server | `192.168.236.30` | Splunk Enterprise, `/var/log/auth.log` (`index=linux`), UFW (`index=firewall`) |
| `DESKTOP-56N78RC` (Windows Target) | Windows 11 | `192.168.236.31` | Splunk Universal Forwarder, Security Event Logs, Sysmon XML (`index=windows`) |
| Kali Linux (Attacker) | Kali Linux | `192.168.236.128` | Network reconnaissance and SSH brute-force simulation |

```mermaid
flowchart LR
    subgraph LAB["VMware NAT network 192.168.236.0/24"]
        K["Kali attacker<br/>192.168.236.128"]
        W["Windows 11 target (.31)<br/>Sysmon + Universal Forwarder"]
        S["Ubuntu siem-server (.30)<br/>Splunk Enterprise + UFW logs"]
    end
    A["5 scheduled alerts<br/>SOC-01 to SOC-05"]
    K -- "port scan, SSH brute force" --> S
    W -- "9997/tcp" --> S
    S --> A
```

## Detection Rules

All five rules are configured as scheduled alerts in Splunk Enterprise (`*/5 * * * *`) and validated against live lab simulations. See [detections/README.md](detections/README.md) for the full SPL queries and evidence screenshots.

| Rule ID | Alert Name | MITRE ATT&CK | Severity | Index / Source |
| :--- | :--- | :--- | :--- | :--- |
| `SOC-01` | Network Port Scan Detected | `T1046` | Medium | `index=firewall` (`ufw`) |
| `SOC-02` | SSH Brute-Force Attempt | `T1110.001` | High | `index=linux` (`linux_secure`) |
| `SOC-03` | Encoded PowerShell Execution | `T1059.001` | High | `index=windows` (Sysmon Event ID 1) |
| `SOC-04` | Unauthorized Local Admin Creation | `T1136.001` / `T1098` | High | `index=windows` (Security 4720, 4732) |
| `SOC-05` | Suspicious Scheduled Task Persistence | `T1053.005` | High | `index=windows` (Sysmon Event ID 1) |

![Triggered Alerts](images/triggered-alerts.png)

*Note: Scheduled alerting requires Splunk Enterprise (60-day trial); Splunk Free does not support alerting.*

## Key Highlights
- **Raw Sysmon XML Parsing:** Deployed without the Sysmon Technical Add-on, using inline `rex` extractions in SPL to parse `Image`, `CommandLine`, `ParentImage`, and `User` from raw XML events.
- **False-Positive Tuning:** Tuned `SOC-04` by scoping `EventCode=4732` to the `Administrators` group, splitting multi-value `Account_Name` fields with `mvindex()`, and filtering out machine accounts (`%$`), cutting alert volume from 11 events to 2 (81.8% fewer alerts; all 9 false positives removed).
- **Alert Correlation and Triage:** Correlated all five triggered alerts into two end-to-end SOC incident reports covering network/Linux brute-force ([INC-01](reports/incident-01-linux-recon-bruteforce.md)) and Windows post-exploitation persistence ([INC-02](reports/incident-02-windows-persistence.md)).

## Repository Structure

| Folder | Contents |
| :--- | :--- |
| [`docs/`](docs/) | Architecture and lab setup notes |
| [`configs/`](configs/) | Sanitized Splunk, Sysmon, and firewall configurations |
| [`detections/`](detections/) | Five SPL detection rules, alert settings, and screenshots |
| [`tests/`](tests/) | Attack simulation commands used to validate each rule |
| [`tuning/`](tuning/) | Before/after false-positive tuning case study for `SOC-04` |
| [`reports/`](reports/) | Tier 1 SOC incident reports (`INC-01` and `INC-02`) |
| [`images/`](images/) | Splunk detection, tuning, and triggered alert screenshots |
