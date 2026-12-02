# Splunk Detection Rules and Alerts

All five rules below are configured in Splunk Enterprise as scheduled alerts (`*/5 * * * *`, trigger condition: `Number of Results > 0`, action: `Add to Triggered Alerts`).

> **Note on Sysmon XML Parsing:** Splunk was deployed without the Sysmon Technical Add-on, so fields like `Image`, `CommandLine`, `ParentImage`, and `User` are not auto-extracted. Rules `SOC-03` and `SOC-05` use inline `rex` commands to parse the raw XML from `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`.

## Triggered Alerts
![Triggered Alerts](../images/triggered-alerts.png)

## SOC-01: Network Port Scan Detected (`T1046`)
- **Severity:** Medium
- **Description:** Alerts when a single source IP is blocked by UFW on 5 or more unique destination ports (`DPT`).

```spl
index=firewall sourcetype=ufw "UFW BLOCK"
| stats count as blocked_packets, dc(DPT) as unique_ports, values(DPT) as sample_ports by SRC, DST
| where unique_ports >= 5
```
![SOC-01 Detection](../images/detection-01-port-scan.png)

## SOC-02: SSH Brute-Force Attempt (`T1110.001`)
- **Severity:** High
- **Description:** Parses source IP and username from failed SSH logins in `/var/log/auth.log` and alerts at 5 or more failed attempts.

```spl
index=linux sourcetype=linux_secure "Failed password"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failed_attempts, values(target_user) as targeted_users, earliest(_time) as first_seen, latest(_time) as last_seen by src_ip, host
| where failed_attempts >= 5
| convert ctime(first_seen) ctime(last_seen)
```
![SOC-02 Detection](../images/detection-02-ssh-bruteforce.png)

## SOC-03: Encoded PowerShell Execution (`T1059.001`)
- **Severity:** High
- **Description:** Flags Sysmon Process Creation (`EventID 1`) where `powershell.exe` runs with encoded command flags (`-EncodedCommand`, `-enc`, `-e`).

```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "<EventID>1</EventID>"
| rex "<Data Name=.Image.>(?<Image>[^<]+)</Data>"
| rex "<Data Name=.CommandLine.>(?<CommandLine>[^<]+)</Data>"
| rex "<Data Name=.ParentImage.>(?<ParentImage>[^<]+)</Data>"
| rex "<Data Name=.User.>(?<User>[^<]+)</Data>"
| where like(lower(Image), "%powershell.exe") AND (like(lower(CommandLine), "%-encodedcommand%") OR like(lower(CommandLine), "%-enc %") OR like(lower(CommandLine), "% -e %"))
| table _time, host, User, ParentImage, Image, CommandLine
```
![SOC-03 Detection](../images/detection-03-encoded-powershell.png)

## SOC-04: Unauthorized Local Admin Creation (`T1136.001` / `T1098`)
- **Severity:** High
- **Description:** Flags local user creation (`4720`) and additions to the local `Administrators` group (`4732`), excluding machine accounts ending in `$`.

```spl
index=windows sourcetype="WinEventLog:Security" (EventCode=4720 OR (EventCode=4732 Group_Name="Administrators"))
| eval actor=mvindex(Account_Name, 0), target_account=mvindex(Account_Name, 1)
| where NOT like(actor, "%$")
| fillnull value="N/A" Group_Name
| table _time, host, EventCode, actor, target_account, Group_Name
```
![SOC-04 Detection](../images/detection-04-local-admin-creation.png)

## SOC-05: Suspicious Scheduled Task Persistence (`T1053.005`)
- **Severity:** High
- **Description:** Detects `schtasks.exe` creating a new scheduled task (`/create`) via Sysmon Process Creation (`EventID 1`).

```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "<EventID>1</EventID>"
| rex "<Data Name=.Image.>(?<Image>[^<]+)</Data>"
| rex "<Data Name=.CommandLine.>(?<CommandLine>[^<]+)</Data>"
| rex "<Data Name=.ParentImage.>(?<ParentImage>[^<]+)</Data>"
| rex "<Data Name=.User.>(?<User>[^<]+)</Data>"
| where like(lower(Image), "%\\schtasks.exe") AND like(lower(CommandLine), "%/create%")
| table _time, host, User, ParentImage, CommandLine
```
![SOC-05 Detection](../images/detection-05-scheduled-task.png)

## Limitations and Future Work
- **SOC-01 (Port Scan):** UFW applies built-in log rate limiting by default, which can cap the number of logged blocked packets during fast scans.
- **SOC-02 (SSH Brute-Force):** The rule tracks failed logins only and does not correlate them with a subsequent `Accepted password` event from the same IP.
- **SOC-03 (Encoded PowerShell):** Currently matches `powershell.exe` with `-EncodedCommand`, `-enc`, and `-e`. It does not yet cover PowerShell 7 (`pwsh.exe`) or shorthand flags like `-ec`.
- **SOC-04 (Local Admin Creation):** EventCode `4732` logs the member SID rather than the username in some raw views, so correlating it with `4720` or resolving the SID improves triage speed.
- **Alert Throttling:** Scheduled alerts currently run every 5 minutes over a 24-hour window without suppression/throttling, which would cause repeat firing in a production environment.
