# Incident Report: INC-02 - Encoded PowerShell and Local Persistence

## 1. Incident Summary
- **Incident ID:** INC-02
- **Date:** 2026-12-02
- **Severity:** High
- **Status:** Contained / Closed (Lab Simulation)
- **Affected Host:** `DESKTOP-56N78RC` (Windows 11, `192.168.236.31`)
- **Compromised / Actor Account:** `DESKTOP-56N78RC\target`
- **Triggered Alerts:** `SOC-03: Encoded PowerShell Execution`, `SOC-04: Unauthorized Local Admin Creation`, `SOC-05: Suspicious Scheduled Task Persistence`
- **Disposition:** True Positive (Lab Simulation)

## 2. Executive Overview
Splunk Enterprise triggered three high-severity endpoint alerts on `DESKTOP-56N78RC` (`192.168.236.31`) under the user context `DESKTOP-56N78RC\target`. Telemetry from Sysmon (`EventID 1`) and Windows Security logs (`EventCode 4720`, `4732`) showed obfuscated PowerShell execution using `-WindowStyle Hidden -EncodedCommand`, followed by the creation of a new local user (`backdoor_test`) added to the local `Administrators` group, and the registration of a logon-triggered scheduled task named `SysUpdateCheck`.

## 3. Detection and Evidence

### Phase 1: Obfuscated Execution (`SOC-03`)
- **Log Source:** `index=windows`, `sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` (`EventID 1`)
- **Observation:** `powershell.exe` spawned a child `powershell.exe` process with `-NoProfile -WindowStyle Hidden -EncodedCommand`, a common technique used to hide command-line payloads.
- **Decoded Payload:** Decoding the Base64 string from UTF-16LE reveals `Write-Output "SIEM_TEST_PAYLOAD"`.

![SOC-03 Encoded PowerShell](../images/detection-03-encoded-powershell.png)

### Phase 2: Account Creation and Privilege Escalation (`SOC-04`)
- **Log Source:** `index=windows`, `sourcetype="WinEventLog:Security"` (`EventCode 4720`, `4732`)
- **Observation:** Actor `target` created the local account `backdoor_test` (`EventCode 4720`), followed 134 ms later by a `4732` `Administrators` group addition (logged with `-` in the `target_account` field).

![SOC-04 Local Admin Creation](../images/detection-04-local-admin-creation.png)

### Phase 3: Scheduled Task Persistence (`SOC-05`)
- **Log Source:** `index=windows`, `sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` (`EventID 1`)
- **Timestamp:** `2026-12-02 01:47:22.667`
- **Observation:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` spawned `"C:\WINDOWS\system32\schtasks.exe" /create /tn SysUpdateCheck /tr "cmd.exe /c whoami" /sc onlogon /f` under `DESKTOP-56N78RC\target` to establish persistence at user logon.

![SOC-05 Scheduled Task](../images/detection-05-scheduled-task.png)

### Timeline
| Time (UTC) | Event | Source |
| :--- | :--- | :--- |
| `2026-12-02 01:45:55` | Encoded PowerShell launched (`SOC-03`) | Sysmon Event ID 1 |
| `2026-12-02 01:47:06.204` | Local user `backdoor_test` created (`4720`) | Windows Security |
| `2026-12-02 01:47:06.338` | Added to `Administrators` group (`4732`), 134 ms later | Windows Security |
| `2026-12-02 01:47:22` | Scheduled task `SysUpdateCheck` created (`SOC-05`) | Sysmon Event ID 1 |

## 4. Indicators of Compromise (IOCs)
| Type | Value | Context |
| :--- | :--- | :--- |
| Hostname / IP | `DESKTOP-56N78RC` (`192.168.236.31`) | Affected Windows 11 endpoint |
| Actor Account | `DESKTOP-56N78RC\target` | Account executing all three stages |
| Rogue Local User | `backdoor_test` | Unauthorized account added to `Administrators` |
| Scheduled Task | `SysUpdateCheck` | Logon-triggered persistence task (`cmd.exe /c whoami`) |
| Process Chain | `powershell.exe` -> `schtasks.exe` | Suspicious parent-child execution |
| Encoded Payload | `VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMASQBFAE0AXwBUAEUAUwBUAF8AUABBAFkATABPAEEARAAiAA==` | Base64 UTF-16LE for `Write-Output "SIEM_TEST_PAYLOAD"` |

## 5. MITRE ATT&CK Mapping
| Tactic | Technique | ID |
| :--- | :--- | :--- |
| Execution | Command and Scripting Interpreter: PowerShell | `T1059.001` |
| Persistence | Create Account: Local Account | `T1136.001` |
| Persistence / Privilege Escalation | Account Manipulation | `T1098` |
| Persistence | Scheduled Task/Job: Scheduled Task | `T1053.005` |

## 6. Containment and Remediation
*Note: In this lab simulation, `backdoor_test` and `SysUpdateCheck` were removed immediately after validation using the cleanup commands in `tests/README.md`.*
1. **Remove Rogue Account:** Delete the unauthorized local admin account (`net user backdoor_test /delete`) and audit `net localgroup Administrators` for any other unknown members.
2. **Delete Malicious Scheduled Task:** Remove the persistence task (`schtasks /delete /tn "SysUpdateCheck" /f`) and review Task Scheduler for other recently created tasks.
3. **Reset Compromised Credentials:** Force a password reset for `DESKTOP-56N78RC\target` and review recent logon events (`EventCode 4624`) to determine initial access.
4. **Enable PowerShell Script Block Logging:** Turn on Event ID `4104` via Group Policy so future encoded PowerShell payloads are logged in plaintext.
