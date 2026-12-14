# Case 01: RDP Brute-Force Simulation & Triage (`T1110`)

- **MITRE ATT&CK:** `T1110` (Brute Force)
- **Attack Vector:** Remote Desktop Protocol (RDP) credential brute-force
- **Attack Tool:** Crowbar `crowbar -b rdp`
- **Source Host:** `kali` `192.168.10.250`
- **Target Host & Account:** `ADDC01` `192.168.10.10` with RDP enabled; targeted user `tsmith`
- **Wordlist Setup:** First 20 lines of `rockyou.txt` (`head -n 20`) exported to `passwords.txt` with the target password appended for lab validation
- **Primary Log Source & Index:** Windows Security logs ingested into Splunk `index=endpoint`

---

## 1. Attack Simulation Summary

1. **Network & Target Configuration**
   - Assigned a static IP `192.168.10.250` to the Kali Linux host and verified connectivity to the lab subnet and Splunk server.
   - Enabled Remote Desktop connections on the Windows target host and added permitted domain user accounts `jsmith` and `tsmith`.
2. **Wordlist Preparation**
   - Extracted `rockyou.txt.gz` on Kali Linux and created a 20-entry `passwords.txt` file, appending the valid password at the end to verify detection of both failed and successful authentication stages.
3. **Brute-Force Execution**
   - Executed Crowbar targeting RDP on `192.168.10.10/32` for `tsmith`:
     ```bash
     crowbar -b rdp -u tsmith -C passwords.txt -s 192.168.10.10/32
     ```
   - Generated 20 failed authentication attempts followed by 1 successful RDP logon once the matching password was tested.

---

## 2. Telemetry & Splunk Investigation

Querying Splunk `Search & Reporting` -> `index=endpoint`, scoped to the attack time window and `tsmith` surfaced two primary Windows Security event types:

- **Event ID `4625` (An account failed to log on):** 20 failed logon events clustered within seconds of each other during the Crowbar password attempts.
- **Event ID `4624` (An account was successfully logged on):** 1 successful logon event immediately following the failed attempts, recording the `kali` source workstation and IP `192.168.10.250`.

### Splunk Queries

**Overview of authentication events for the targeted account:**
```spl
index=endpoint tsmith
| stats count by EventCode, host, ComputerName
| sort - count
```

**Detect rapid bursts of failed logons (`EventCode=4625`):**
```spl
index=endpoint tsmith EventCode=4625
| stats count values(ComputerName) as target_hosts by host, _time
| sort - _time
```

**Inspect successful logon (`EventCode=4624`) for source host and session context:**
```spl
index=endpoint tsmith EventCode=4624
| table _time, host, ComputerName, EventCode, _raw
```

---

## 3. SOC Triage & False-Positive Analysis

### True-Positive Indicators
- High volume of `EventCode=4625` failures clustered tightly within a short time window against one or multiple accounts.
- A subsequent `EventCode=4624` logon success for the targeted account immediately after a burst of `4625` failures.
- Logon source IP or workstation name (`kali` / `192.168.10.250`) not recognized as an authorized administrative jump host or user endpoint.

### Common False Positives & Benign Explanations
- **User typos:** Isolated `4625` events from a legitimate user's assigned workstation without rapid automated retries.
- **Expired service or scheduled task credentials:** Periodic `4625` failures tied to an automated script, mapped drive, or service account rather than an interactive RDP logon burst.
- **Authorized IT administration:** Expected RDP sessions originating from approved management servers or jump hosts during maintenance windows.

### Analyst Triage Checklist
1. Confirm the count and timestamp density of `EventCode=4625` events targeting `tsmith`.
2. Check for any `EventCode=4624` successful logon on the same target host or account during or immediately after the failure spike.
3. Inspect the raw event (`_raw`) to confirm source IP address, workstation name, and logon type.
4. Verify account lockout status and review post-logon process or network activity if `4624` occurred.

---

## 4. Containment & Detection Recommendations

- **Immediate Containment:** Reset the password for `tsmith`, terminate active unauthorized RDP sessions on the target host, and restrict RDP access via host firewall rules or network segmentation.
- **Detection Engineering:**
  - Build a scheduled alert triggering when `EventCode=4625` exceeds a threshold (e.g., `>= 10` failures within 5 minutes) per source IP or target account.
  - Create a correlation rule alerting when a burst of `EventCode=4625` failures is followed by an `EventCode=4624` success for the same user/host.
- **Hardening:** Enforce strong password policies, account lockout thresholds, Network Level Authentication (NLA), and jump-host restrictions for RDP.

---

## 5. Evidence & Artifacts

- **Case File:** `detections-and-triage/01-crowbar-brute-force-triage.md`
- **Related Lab Documentation:** `README.md`, `docs/lab-build-log.md`, `diagrams/lab-topology.png`
