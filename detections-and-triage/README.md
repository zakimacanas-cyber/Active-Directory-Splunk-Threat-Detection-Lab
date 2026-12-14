# Detections & SOC Triage Playbooks

| Case | Scenario | MITRE ATT&CK | Primary Log Sources | Key Event IDs | File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **01** | RDP Brute Force (Crowbar) | `T1110` (Brute Force) | Windows Security (Splunk `index=endpoint`) | `4625`, `4624` | [01-crowbar-brute-force-triage.md](./01-crowbar-brute-force-triage.md) |
| **02** | Endpoint Adversary Emulation (Atomic Red Team) | `T1136.001`, `T1059.001` | Windows / Endpoint Logs (Splunk `index=endpoint`) | Endpoint / PowerShell / Account logs | [02-atomic-red-team-triage.md](./02-atomic-red-team-triage.md) |

---