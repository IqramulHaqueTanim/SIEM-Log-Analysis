# Incident Report: INC-01 - Network Port Scan and SSH Brute-Force

## 1. Incident Summary
- **Incident ID:** INC-01
- **Date:** 2026-12-02
- **Severity:** High
- **Status:** Contained / Closed (Lab Simulation)
- **Affected Host:** `siem-server` (Ubuntu Server, `192.168.236.30`)
- **Source IP:** `192.168.236.128` (Kali Linux)
- **Triggered Alerts:** `SOC-01: Network Port Scan Detected`, `SOC-02: SSH Brute-Force Attempt`
- **Status:** Closed (Lab Simulation)
- **Disposition:** True Positive (Lab Simulation)

## 2. Executive Overview
Splunk Enterprise triggered two sequential alerts targeting `siem-server` (`192.168.236.30`) from a single internal source IP (`192.168.236.128`). First, UFW firewall logs (`index=firewall`) recorded blocked connection attempts across 9 unique destination ports, indicating active port scanning. Shortly after, Linux authentication logs (`index=linux`, `/var/log/auth.log`) recorded 7 failed SSH password attempts against the non-existent user `fakeadmin` within an 18-second window. No successful authentication occurred.

## 3. Detection and Evidence

### Phase 1: Network Reconnaissance (`SOC-01`)
- **Log Source:** `index=firewall`, `sourcetype=ufw`
- **Observation:** `192.168.236.128` triggered `UFW BLOCK` events across 9 unique destination ports on `192.168.236.30`, exceeding the alert threshold of 5 unique ports.
- **Authentication Verification:** Ran `index=linux sourcetype=linux_secure "Accepted" "192.168.236.128"` to confirm no successful login occurred (0 events returned).
  
![SOC-01 Port Scan](../images/detection-01-port-scan.png)

### Phase 2: Credential Access (`SOC-02`)
- **Log Source:** `index=linux`, `sourcetype=linux_secure`
- **Observation:** `192.168.236.128` generated 7 `Failed password` events for `fakeadmin` in 18 seconds, exceeding the alert threshold of 5 failed attempts.

![SOC-02 SSH Brute-Force](../images/detection-02-ssh-bruteforce.png)
## Timeline
| Time | Event | Source |
| :--- | :--- | :--- |
| Prior to SSH attempts | Port scan blocked across 9 unique ports (`SOC-01`) | `ufw` (`index=firewall`) |
| `12/02/26 1:39:51.738789` | First failed SSH login for `fakeadmin` (`SOC-02`) | `/var/log/auth.log` (`index=linux`) |
| `12/02/26 1:40:09.393419` | 7th failed SSH login for `fakeadmin` (`SOC-02`) | `/var/log/auth.log` (`index=linux`) |
## 4. Indicators of Compromise (IOCs)
| Type | Value | Context |
| :--- | :--- | :--- |
| Source IP | `192.168.236.128` | Origin of port scan and SSH brute-force |
| Target IP | `192.168.236.30` | Ubuntu SIEM server (`siem-server`) |
| Targeted Username | `fakeadmin` | Invalid user targeted during SSH brute-force |

## 5. MITRE ATT&CK Mapping
| Tactic | Technique | ID |
| :--- | :--- | :--- |
| Discovery | Network Service Discovery | `T1046` |
| Credential Access | Brute Force: Password Guessing | `T1110.001` |

## 6. Recommended Actions
1. **Block Source IP:** Deny all inbound traffic from `192.168.236.128` at the host firewall (`sudo ufw insert 1 deny from 192.168.236.128 to any`).
2. **Verify No Unauthorized Access:** Audit `/var/log/auth.log` for any `Accepted password` or `Accepted publickey` entries from `192.168.236.128`.
3. **Harden SSH Configuration:** Disable password authentication (`PasswordAuthentication no`) in `/etc/ssh/sshd_config` and enforce SSH key-based login.
4. **Deploy Rate Limiting:** Configure `fail2ban` or UFW `limit` rules on port 22 to automatically ban repeated failed SSH attempts.

