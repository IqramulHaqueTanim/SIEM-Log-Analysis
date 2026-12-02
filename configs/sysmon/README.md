# Sysmon Configuration

- **Config baseline:** SwiftOnSecurity `sysmon-config` (`sysmonconfig-export.xml`), chosen to capture high-value endpoint telemetry (process creation, network connections, registry/file changes) while filtering out benign OS noise.
- **Install command:** `Sysmon64.exe -accepteula -i sysmonconfig-export.xml`
- **Splunk ingestion:** `index=windows`, `sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` (via `WinEventLog://Microsoft-Windows-Sysmon/Operational` with `renderXml = true`)
- **Troubleshooting note:** The Splunk Universal Forwarder initially failed to subscribe to the Sysmon channel with `errorCode=5` (Access Denied). Resolved by reconfiguring the `SplunkForwarder` service to run as `LocalSystem` (`sc.exe config SplunkForwarder obj= LocalSystem`) and restarting the service.
