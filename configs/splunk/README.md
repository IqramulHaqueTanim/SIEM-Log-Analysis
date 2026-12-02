# Splunk Configuration

## Indexes
| Index | Purpose |
| :--- | :--- |
| `windows` | Windows Event Logs (`Security`, `System`, `Application`) and Sysmon |
| `linux` | Ubuntu `/var/log/auth.log` and `/var/log/syslog` |
| `firewall` | Ubuntu UFW (`/var/log/ufw.log`) and Windows Defender Firewall (`pfirewall.log`) |

## Receiving & Forwarding
- **Splunk Web:** `http://192.168.236.30:8000`
- **Receiving Port:** `9997/tcp` (enabled on the Ubuntu Splunk Indexer for the Windows Universal Forwarder)

## Configuration Files
- `indexes.conf`: Custom index definitions for `windows`, `linux`, and `firewall`.
- `ubuntu-inputs.conf`: Sanitized copy of `/opt/splunk/etc/system/local/inputs.conf` on the Ubuntu SIEM server.
- `windows-inputs.conf`: Sanitized copy of `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf` on the Windows 11 target.

## Setup Notes
- Added the `splunk` service user to Ubuntu's `adm` group (`sudo usermod -aG adm splunk`) so Splunk can read `/var/log/auth.log`, `syslog`, and `ufw.log`.
- Extended Ubuntu's default LVM root volume (`ubuntu-lv`) to use the full 40 GB virtual disk after Splunk paused searches at its 5,000 MB minimum free-space threshold.
