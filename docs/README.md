# Lab Architecture & Resource Plan

## Host Environment
- **OS:** Windows 11
- **CPU:** 6 cores / 12 threads
- **RAM:** 16 GB
- **Hypervisor:** VMware Workstation Pro

## Virtual Machines
| VM | OS | Role | IP | RAM | vCPU | Disk (Thin) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **SIEM Server** | Ubuntu Server 26.04.1 LTS (No GUI) | Splunk Enterprise Indexer/Search Head + Linux Syslog & UFW Firewall source | `192.168.236.30` (Static) | 4 GB | 2 | 40 GB |
| **Windows Target** | Windows 11 Enterprise LTSC | Endpoint generating Windows Security, Sysmon, and Windows Firewall logs | DHCP | 4 GB | 2 | 64 GB |
| **Attacker (On-Demand)** | Kali Linux | Generates brute-force, port-scan, and payload traffic during testing | DHCP | 2 GB | 2 | 40 GB |

## Network Design
- **Adapter Mode:** NAT (`VMnet8`) for all VMs
- **Access:** Splunk Web UI accessed from the host browser at `http://192.168.236.30:8000`

## Log Sources
1. **Windows Event Logs + Sysmon:** Forwarded from the Windows Target VM via Splunk Universal Forwarder (port `9997`).
2. **Linux Syslog:** Collected locally on the Ubuntu Server (`/var/log/auth.log`, `/var/log/syslog`).
3. **Firewall Logs:** Collected from Ubuntu UFW (`/var/log/ufw.log`) and Windows Defender Firewall (`pfirewall.log`).
