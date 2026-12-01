# Firewall Logging Configuration

## Ubuntu Server (UFW)
- **Allowed ports:** `22/tcp` (SSH), `8000/tcp` (Splunk Web), `9997/tcp` (Splunk Receiving)
- **Logging enabled:** `sudo ufw logging on` -> `/var/log/ufw.log`
- **Splunk ingestion:** `index=firewall`, `sourcetype=ufw`
- **Verification:** `sudo ufw status verbose`

## Windows 11 Target (Windows Defender Firewall)
- **Logging enabled** for both allowed and dropped connections across all profiles:
  - `netsh advfirewall set allprofiles logging filename %systemroot%\system32\LogFiles\Firewall\pfirewall.log`
  - `netsh advfirewall set allprofiles logging maxfilesize 16384`
  - `netsh advfirewall set allprofiles logging droppedconnections enable`
  - `netsh advfirewall set allprofiles logging allowedconnections enable`
- **Splunk ingestion:** `index=firewall`, `sourcetype=windows_firewall`
- **Verification:** `netsh advfirewall show allprofiles`
