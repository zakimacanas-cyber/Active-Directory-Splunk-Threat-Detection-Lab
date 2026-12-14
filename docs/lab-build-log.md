# Lab Build & Validation Log

Chronological record of environment setup, configuration decisions, and troubleshooting steps across all build phases.

---

## Phase 1: Hypervisor & Base VM Provisioning

- **Actions Taken:**
  - Configured VirtualBox `NAT Network` (`192.168.10.0/24`) with DHCP disabled on the lab interface to maintain deterministic static IPs.
  - Provisioned Windows Server 2022, Windows 10, Ubuntu Server, and Kali Linux VMs.
  - Assigned static IPv4 addresses and set `ADDC01` (`192.168.10.7`) as the primary DNS server for Windows hosts.
- **Validation:**
  - Confirmed bidirectional ICMP/TCP reachability across all four VMs on the internal lab subnet.
  
---

## Phase 2: Sysmon & Splunk SIEM Deployment

- **Actions Taken:**
  - Installed Splunk Enterprise on `splunk` (`Ubuntu Server`), enabled receiving on TCP `9997`, and created index `endpoint`.
  - Deployed Sysmon on `target-PC` and `ADDC01` using `../configs/sysmon/sysmonconfig.xml`.
  - Installed Splunk Universal Forwarder on both Windows hosts and configured `inputs.conf` to forward `Security`, `System`, `Application`, and `Microsoft-Windows-Sysmon/Operational` logs to `192.168.10.10:9997`.
- **Validation:**
  - Ran `index=endpoint | stats count by host, source | sort host, -count` in Splunk Web and confirmed live ingestion from both `ADDC01` and `target-PC`.

![Splunk Forwarder Ingestion](/screenshots/splunk-forwarder-ingestion.png)

---

## Phase 3: Active Directory Domain Setup

- **Actions Taken:**
  - Installed the **Active Directory Domain Services (AD DS)** role on `ADDC01` (`192.168.10.7`) and promoted the server to a Domain Controller for `zaki.local`.
  - Created structured Organizational Units (`IT`, `HR`) and provisioned standard domain user accounts (`jsmith` for Jenny Smith in `IT` and `tsmith` for Terry Smith in `HR`).
  - Joined `target-PC` (`target-PC.zaki.local`) to the `zaki.local` domain.

- **Validation:**
  - Confirmed `ADDC01` is active on `zaki.local` (`192.168.10.7`) and both `ADDC01.zaki.local` and `target-PC.zaki.local` appear as enabled computer objects in Active Directory (`Get-ADComputer`).
  - Verified domain user accounts **Terry Smith** (`zaki.local/HR/Terry Smith`) and **Jenny Smith** (`zaki.local/IT/Jenny Smith`) reside under their respective OUs in Active Directory Users and Computers (ADUC).

![AD Domain Users](/screenshots/ad-domain-users.png)

---

## Phase 4: Attack Simulation & Adversary Emulation (Kali Linux & Atomic Red Team)

- **Actions Taken:**
  - Configured the Kali Linux attack host `kali` on `192.168.10.250`, installed `crowbar`, and prepared a targeted password list (`passwords.txt`) extracted from `rockyou.txt` with the valid test credential appended.
  - Enabled Remote Desktop Protocol (RDP) on `target-PC` (`target-PC.zaki.local`) and granted remote login permissions to domain users `zaki\jsmith` and `zaki\tsmith`.
  - Executed an RDP brute-force attack (`crowbar -b rdp`) from Kali Linux against `target-PC` targeting `tsmith`.
  - Configured PowerShell execution policy (`Set-ExecutionPolicy Bypass -Scope CurrentUser`), added a lab folder exclusion in Windows Defender, and installed the **Atomic Red Team** framework (`Install-AtomicRedTeam -getAtomics`) on `target-PC`.
  - Executed adversary emulation tests for local account creation (`Invoke-AtomicTest T1136.001`) and PowerShell command execution (`Invoke-AtomicTest T1059.001`).

- **Validation:**
  - Confirmed Crowbar generated 20 failed RDP logon events (`EventCode=4625`) followed by 1 successful logon (`EventCode=4624`) for `tsmith` in Splunk (`index=endpoint`), attributing the source IP (`192.168.10.250`) to the Kali Linux host.
  - Verified Atomic Red Team execution telemetry in `index=endpoint`, confirming visibility of local account creation (`NewLocalUser`).
  - Documented full investigation steps, Splunk queries, and false-positive triage playbooks in `../detections-and-triage/01-crowbar-brute-force-triage.md` and `../detections-and-triage/02-atomic-red-team-triage.md`.

![Crowbar RDP BruteForce](/screenshots/crowbar-rdp-bruteforce.png)
![Atomic Red Team Execution](/screenshots/atomic-redteam-execution-01.png)
![Atomic Red Team Execution](/screenshots/atomic-redteam-execution-02.png)
![Splunk Brute Force Events](/screenshots/splunk-bruteforce-events-4624.png)
![Splunk Brute Force Events](/screenshots/splunk-bruteforce-events-4625.png)
![Atomic Red Team Telemetry](/screenshots/atomic-redteam-telemetry-newlocaluser-01.png)
![Atomic Red Team Telemetry](/screenshots/atomic-redteam-telemetry-newlocaluser-02.png)
![Atomic Red Team Telemetry](/screenshots/atomic-redteam-telemetry-powershell-01.png)
![Atomic Red Team Telemetry](/screenshots/atomic-redteam-telemetry-powershell-02.png)

---