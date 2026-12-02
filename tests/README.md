# Attack Simulations and Validation

Five attack scenarios were run inside the VMware lab to generate telemetry across Linux (`index=linux`), UFW (`index=firewall`), and Windows/Sysmon (`index=windows`).

## Lab Hosts
- **Attacker:** Kali Linux (`192.168.236.128`)
- **SIEM / Linux Target:** `siem-server` (Ubuntu Server, `192.168.236.30`)
- **Windows Target:** `DESKTOP-56N78RC` (Windows 11, `192.168.236.31`)

## Simulation Summary

| #   | Scenario                     | MITRE ATT&CK          | Source                   | Target                           | Log Source                                      |
| :-- | :--------------------------- | :-------------------- | :----------------------- | :------------------------------- | :---------------------------------------------- |
| 1   | Network Port Scan            | `T1046`               | Kali (`192.168.236.128`) | `siem-server` (`192.168.236.30`) | `ufw` (`index=firewall`)                        |
| 2   | SSH Brute-Force              | `T1110.001`           | Kali (`192.168.236.128`) | `siem-server` (`192.168.236.30`) | `linux_secure` (`index=linux`)                  |
| 3   | Encoded PowerShell Execution | `T1059.001`           | `DESKTOP-56N78RC`        | `DESKTOP-56N78RC`                | Sysmon Event ID 1 (`index=windows`)             |
| 4   | Local Admin Account Creation | `T1136.001` / `T1098` | `DESKTOP-56N78RC`        | `DESKTOP-56N78RC`                | Security Event IDs 4720, 4732 (`index=windows`) |
| 5   | Scheduled Task Persistence   | `T1053.005`           | `DESKTOP-56N78RC`        | `DESKTOP-56N78RC`                | Sysmon Event ID 1 (`index=windows`)             |

## Commands Used

### 1. Network Port Scan (`T1046`) - Kali Linux
```bash
nmap -Pn --top-ports 100 192.168.236.30
```

### 2. SSH Brute-Force (`T1110.001`) - Kali Linux
```bash
for i in {1..10}; do
  sshpass -p "WrongPass$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=2 fakeadmin@192.168.236.30 exit 2>/dev/null
done
```
*Note: 7 of the 10 iterations reached the `Failed password` stage in `/var/log/auth.log`; the remaining 3 timed out at `ConnectTimeout=2` before authentication completed.*

### 3. Encoded PowerShell Execution (`T1059.001`) - Windows Admin PowerShell
```powershell
$cmd = 'Write-Output "SIEM_TEST_PAYLOAD"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $encoded
```

### 4. Local Admin Account Creation (`T1136.001` / `T1098`) - Windows Admin PowerShell
```powershell
net user backdoor_test "LabPass!2026" /add
net localgroup Administrators backdoor_test /add
net user backdoor_test /delete
```

### 5. Scheduled Task Persistence (`T1053.005`) - Windows Admin PowerShell
```powershell
schtasks /create /tn "SysUpdateCheck" /tr "cmd.exe /c whoami" /sc onlogon /f
schtasks /delete /tn "SysUpdateCheck" /f
```
