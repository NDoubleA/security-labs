# Security Engineering & Detection Labs

**Author:** Nigel Amoah · CompTIA CySA+ · Security+ · Microsoft Azure Fundamentals (AZ-900) · SC Eligible (London, UK)  
**Related Tooling:** [LogSense (Python Log/Email Triage + `forge-guard` CI/CD)](https://github.com/NDoubleA/LogSense)

Hands-on blue-team detection engineering, Windows endpoint telemetry analysis, and custom Sigma/Wazuh rules mapped to **MITRE ATT&CK**.

---

## Featured Detection Labs

| Lab / Case | MITRE ATT&CK | Telemetry & Stack | Artifacts |
| :--- | :--- | :--- | :--- |
| **Windows Password Spray Detection** | `T1110.003` (Brute Force: Password Spraying) | Windows 11 · Sysmon · Event IDs `4625`, `4648`, `4624` · Sigma · Wazuh | [Live Report ↗](https://ndoublea.github.io/security-labs/Detections/2026-10-24-t1110.003-password-spray.html) · [Source](Detections/2026-10-24-t1110.003-password-spray.html) |
| **Suspicious PowerShell Execution** | `T1059.001` (Command & Scripting Interpreter: PowerShell) | Windows Event Logs · Sysmon · Custom Detection Rules | [Live Report ↗](https://ndoublea.github.io/security-labs/Detections/2026-10-24-t1059.001-suspicious-powershell.html) · [Source](Detections/2026-10-24-t1059.001-suspicious-powershell.html) |
| **Windows Network Logon Forensics** | Lateral Movement / Auth Triage | Event ID `4624` (Logon Type 3) Evidence Breakdown | [Live Report ↗](https://ndoublea.github.io/security-labs/Evidence/2026-10-24-windows-4624-type3-logon.html) · [Source](Evidence/2026-10-24-windows-4624-type3-logon.html) |
| **Custom Detection Rules** | Multi-Technique | Wazuh & Sigma Rule Definitions | [`Detections/rules/`](Detections/rules/) |

---

## Methodology
Every lab follows a repeatable **Detect → Investigate → Contain → Verify** workflow:
1. **Simulate:** Generate realistic attacker telemetry in an isolated Windows/Linux lab.
2. **Author:** Write and validate custom **Sigma / Wazuh** detection logic.
3. **Triage:** Build a first-hour investigation timeline, scope impacted accounts, and confirm True Positive verdict.
4. **Contain & Document:** Execute account containment/remediation and document residual telemetry gaps.
