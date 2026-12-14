# Case 02: Endpoint Adversary Emulation & Triage (`T1136.001` & `T1059.001`)

- **MITRE ATT&CK:** `T1136.001` (Create Account: Local Account), `T1059.001` (Command and Scripting Interpreter: PowerShell)
- **Attack Vector:** Endpoint persistence via local account creation and script-based execution via PowerShell
- **Emulation Framework:** Atomic Red Team (`Invoke-AtomicRedTeam`)
- **Target Host:** Windows workstation (`target-PC`)
- **Primary Log Source & Index:** Windows / Endpoint logs ingested into Splunk (`index=endpoint`)

---

## 1. Adversary Emulation Summary

1. **Environment & Framework Setup**
   - Launched PowerShell with administrative privileges on the Windows target host and configured the execution policy (`Set-ExecutionPolicy Bypass -Scope CurrentUser`).
   - Added a Windows Defender exclusion for the lab directory (`C:\`) so Atomic Red Team payloads and test scripts would not be quarantined prior to telemetry collection.
   - Installed the Atomic Red Team framework and atomics library (`Install-AtomicRedTeam -getAtomics`) into `C:\AtomicRedTeam\atomics`.
2. **Test 1 — Local Account Creation (`T1136.001`)**
   - Executed `Invoke-AtomicTest T1136.001` to emulate an adversary establishing local persistence.
   - The atomic test created a new local user account (`NewLocalUser`) on the endpoint.
3. **Test 2 — PowerShell Execution (`T1059.001`)**
   - Executed `Invoke-AtomicTest T1059.001` to emulate malicious PowerShell command-line execution.
   - Observed command-line arguments containing execution bypass flags (`-ExecutionPolicy Bypass`, `-NoProfile`, and encoded/XML execution parameters) alongside Windows Defender telemetry.

---

## 2. Telemetry & Splunk Investigation

Querying Splunk `Search & Reporting` -> `index=endpoint`, scoped to the test execution window) highlighted both expected telemetry and the operational importance of accounting for log ingestion latency and visibility gaps:

- **Local Account Creation (`T1136.001`):** Searching for `NewLocalUser` in `index=endpoint` initially returned zero events due to `splunk` and `target-PC` timezones not being in sync (8 hr difference) then populated once time range was set to `all time`, ingestion caught up demonstrating how Atomic Red Team validates whether endpoint auditing and Splunk forwarding are capturing account creation events.
- **PowerShell Execution (`T1059.001`):** Searching `index=endpoint` surfaced the executed PowerShell command-line parameters (`Bypass`, `NoProfile`), confirming visibility into suspicious script execution flags.

### Splunk Queries

**Search for local account creation artifacts (`T1136.001`):**
```spl
index=endpoint NewLocalUser
| table _time, host, ComputerName, EventCode, _raw
| sort - _time
```

**Detect suspicious PowerShell execution flags (`T1059.001`):**
```spl
index=endpoint (powershell OR powershell.exe) (Bypass OR -NoProfile OR -enc)
| table _time, host, ComputerName, EventCode, _raw
| sort - _time
```

**Combined Atomic Red Team telemetry overview:**
```spl
index=endpoint (NewLocalUser OR (Bypass AND NoProfile))
| stats count by host, ComputerName, EventCode
| sort - count
```

---

## 3. SOC Triage & False-Positive Analysis

### True-Positive Indicators
- Creation of an unauthorized or unexpected local user account (such as `NewLocalUser` or non-standard naming conventions) outside approved IT provisioning workflows.
- PowerShell invocations combining `-ExecutionPolicy Bypass` and `-NoProfile` launched interactively or from non-administrative parent processes.
- Correlation of suspicious PowerShell execution followed closely by local account creation on the same endpoint.

### Common False Positives & Benign Explanations
- **IT provisioning & imaging scripts:** Authorized local account creation performed during initial workstation setup or onboarding by approved deployment tools.
- **Signed administrative scripts & RMM tools:** Legitimate management agents, software installers, or scheduled maintenance tasks invoking PowerShell with `-NoProfile` or `-ExecutionPolicy Bypass`.
- **Authorized red-team / purple-team exercises:** Scheduled adversary emulation runs executed by security engineers on designated lab or test hosts.

### Analyst Triage Checklist
1. Verify whether the newly created local account (`NewLocalUser`) corresponds to an approved change ticket or IT provisioning task.
2. Inspect the full PowerShell command line and parent process context to determine what script or payload was executed.
3. Check the user context and source host (`ComputerName` / `host`) to confirm whether an administrator or compromised user initiated the activity.
4. Account for SIEM ingestion delay when validating recent alerts, and confirm whether local audit policies (e.g., Audit User Account Management, PowerShell Script Block Logging, or Sysmon) are enabled if expected events are missing.

---

## 4. Containment & Detection Recommendations

- **Immediate Containment:** Remove the unauthorized local test account (`net user "NewLocalUser" /delete` or run Atomic Red Team cleanup via `Invoke-AtomicTest T1136.001 -Cleanup`), isolate the host if malicious follow-on activity is confirmed, and remove temporary Defender exclusions after lab testing.
- **Detection Engineering:**
  - Alert on any local user account creation event on domain-joined workstations where local accounts should rarely be created.
  - Build a detection rule flagging PowerShell executions using `-ExecutionPolicy Bypass` paired with `-NoProfile` or obfuscated arguments.
- **Telemetry & Visibility Hardening:** Ensure Windows Security auditing (`4720` for local account creation), PowerShell Script Block Logging (`4104`), and Sysmon (`EventCode=1` process creation) are enabled and forwarded cleanly into Splunk (`index=endpoint`)

---

## 5. Evidence & Artifacts

- **Case File:** `detections-and-triage/02-atomic-red-team-triage.md`
- **Related Lab Documentation:** `README.md`, `docs/lab-build-log.md`, `diagrams/lab-topology.png`