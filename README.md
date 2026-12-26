# Microsoft Sentinel Threat Detection & SIEM Lab

A cloud SIEM and detection engineering lab built from scratch in Microsoft Azure. Instead of using sample datasets or default templates, I deployed an exposed Windows 10 honeypot VM, streamed host telemetry through the Azure Monitor Agent (AMA), ran a 4-stage attack chain from Kali Linux, wrote 6 custom KQL analytics rules mapped to MITRE ATT&CK, built a 3-widget SOC workbook, and wired up a serverless Azure Logic App for automated incident triage commentary.

![Sentinel Visual Investigation Graph](screenshots/16_sentinel_investigation_graph_hero.png)

*Microsoft Sentinel Investigation Graph correlating `vm-honeypot`, `labadmin`, and the backdoor account `hacker_persist`.*

---

## Architecture

```mermaid
flowchart LR
    A["Kali Linux &<br/>Internet Scanners"] -->|"Inbound RDP (3389)<br/>Hydra / Post-Exploit"| B["Windows 10 Honeypot<br/>(vm-honeypot)"]
    B -->|"Azure Monitor Agent<br/>(DCR: AllEvents)"| C["Log Analytics Workspace<br/>(law-sentinel-lab-01)"]
    D["Entra ID<br/>SigninLogs"] --> C
    C --> E["Microsoft Sentinel<br/>(6 Custom KQL Rules)"]
    E --> F["Visual Investigation<br/>Graph & Workbook"]
    E --> G["Azure Logic App<br/>(Auto-Triage Playbook)"]
```

| Component | Configuration |
| :--- | :--- |
| **Subscription & Region** | Azure for Students, `rg-sentinel-lab` in `East Asia` (chosen to avoid `East US` quota limits) |
| **SIEM & Workspace** | Microsoft Sentinel on Log Analytics Workspace `law-sentinel-lab-01` |
| **Telemetry Agent** | Azure Monitor Agent (AMA) with Data Collection Rule `dcr-windows-security-events` (`AllEvents`) |
| **Honeypot VM** | Windows 10 Pro (`vm-honeypot`, `Standard_B2ats_v2`), RDP 3389 exposed via NSG, guest firewall disabled |
| **Attacker Host** | Kali Linux (`Nmap`, `THC-Hydra`) |
| **SOAR** | Azure Logic Apps (`Consumption` serverless tier — `$0` out-of-pocket) |

---

## MITRE ATT&CK Detection Matrix

| Tactic | Technique | Analytics Rule | Data Source | Severity | Query |
| :--- | :---: | :--- | :--- | :---: | :--- |
| Credential Access | `T1110.001` | Potential RDP Brute Force Attack | `SecurityEvent` (`4625`) | Medium | [`rule1_rdp_bruteforce.kql`](kql-rules/rule1_rdp_bruteforce.kql) |
| Initial Access | `T1078` | Brute Force Success Correlation | `SecurityEvent` (`4625` + `4624`) | High | [`rule2_bruteforce_success.kql`](kql-rules/rule2_bruteforce_success.kql) |
| Persistence | `T1136.001` | Suspicious Local Account Created | `SecurityEvent` (`4720`) | High | [`rule3_account_creation_persistence.kql`](kql-rules/rule3_account_creation_persistence.kql) |
| Privilege Escalation | `T1098` | Local Admin Group Member Added | `SecurityEvent` (`4732`) | High | [`rule3_account_creation_persistence.kql`](kql-rules/rule3_account_creation_persistence.kql) |
| Execution | `T1059.001` | Obfuscated PowerShell Execution | `SecurityEvent` (`4688`, `4104`) | Medium | [`rule4_powershell_obfuscated.kql`](kql-rules/rule4_powershell_obfuscated.kql) |
| Defense Evasion | `T1070.001` | Security Event Log Cleared | `SecurityEvent` (`1102`) | High | [`rule5_log_cleared_defense_evasion.kql`](kql-rules/rule5_log_cleared_defense_evasion.kql) |
| Initial Access | `T1078.004` | Entra ID Impossible Travel | `SigninLogs` | Medium | [`rule6_impossible_travel.kql`](kql-rules/rule6_impossible_travel.kql) |

---

## Attack Simulation & Highlighted KQL Rules

I executed a 4-stage attack chain and verified raw logs in `SecurityEvent` before enabling alerts:

1. **RDP Brute Force (`T1110.001`):** Probed port `3389` with `nmap` and ran `THC-Hydra` against `administrator`.
2. **Backdoor Persistence (`T1136.001`, `T1098`):** Created `backdoor_guest` and added it to local `Administrators`.
3. **Obfuscated PowerShell (`T1059.001`):** Ran `powershell -nop -w hidden -enc ...`.
4. **Log Wiping (`T1070.001`):** Ran `wevtutil cl Security` to generate Event ID `1102`.

> [!NOTE]
> **Reducing Alert Fatigue via Correlation:** Alerting on failed logins (`4625`) alone creates constant noise from internet scanners. Rule 2 uses an `inner join` between 3+ failed logons and a subsequent successful logon (`4624`) from the same external IP (`SuccessTime >= LastFail`) so high-severity alerts fire only on confirmed compromise.

```kql
let FailedLogons = SecurityEvent
    | where TimeGenerated >= ago(1h)
    | where EventID == 4625
    | where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
    | summarize FailedCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated) by Computer, Account, IpAddress
    | where FailedCount >= 3;
SecurityEvent
| where TimeGenerated >= ago(1h)
| where EventID == 4624
| where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
| project SuccessTime = TimeGenerated, Computer, CompromisedAccount = Account, IpAddress, LogonType
| join kind=inner (FailedLogons) on Computer, IpAddress
| where SuccessTime >= LastFail
| extend HostName = tostring(split(Computer, ".")[0])
```

---

## SOC Workbook & SOAR Automation

### Interactive SOC Operations Dashboard
Built a 3-widget workbook ([`workbook/soc_operations_dashboard.kql`](workbook/soc_operations_dashboard.kql)) tracking failed logon spikes, top targeted accounts, and attacker coordinates plotted via `geo_info_from_ip_address(IpAddress)`:

![SOC Workbook Charts](screenshots/17a_sentinel_soc_workbook_dashboard_charts.png)
![SOC Workbook Map](screenshots/17b_sentinel_soc_workbook_dashboard_map.png)

### Azure Logic App Auto-Triage Playbook
Deployed `playbook-incident-auto-triage` ([`soar-playbook/README.md`](soar-playbook/README.md)) to trigger on new Sentinel incidents and post structured L1 triage steps directly onto the incident timeline using the dynamic `Incident ARM ID`:

![Logic App SOAR Playbook](screenshots/23_logic_app_soar_playbook_designer.png)

<details>
<summary><strong>View Additional Lab Evidence (Telemetry Verification & Triggered Incidents)</strong></summary>

#### Raw Event ID 4625 Telemetry Verified in KQL
![Raw Telemetry Verified](screenshots/08_sentinel_kql_raw_attack_telemetry_verified.png)

#### Sentinel Incidents Queue
![Incidents Blade](screenshots/14_sentinel_incidents_blade_triggered.png)

</details>

---

## Lab vs. Production Notes

| Area | This Lab | Production Environment |
| :--- | :--- | :--- |
| **Network Exposure** | Public RDP open on a single VM for honeypot traffic | Zero public RDP; Azure Bastion or VPN behind segmented VNets |
| **Endpoint Telemetry** | AMA collecting Windows `SecurityEvent` | AMA + Sysmon + Microsoft Defender for Endpoint (MDE) |
| **Rule Management** | Authored manually in the Sentinel portal | Detection-as-Code versioned in Git and deployed via CI/CD |
| **SOAR Actions** | Auto-posts triage comments on new incidents | Enriches via TI APIs, revokes Entra ID sessions, blocks IPs with analyst approval |
| **Cost Control** | Student credits + manual VM shutdown (`$0` spent) | Commitment tiers, Basic Logs for noisy sources, cold export to ADLS |

---

## Repository Structure

```text
├── README.md
├── kql-rules/          # 6 standalone KQL analytics rules
├── workbook/           # SOC operations workbook queries
├── soar-playbook/      # Azure Logic App triage playbook notes
└── screenshots/        # 24 lab verification screenshots (01–23)
```

## Key Takeaways

- **Filtering noise comes first:** Excluding empty IPs and loopback addresses (`-`, `127.0.0.1`, `::1`) removed most false positives immediately.
- **Correlation beats static counts:** Joining `4625` failures with a subsequent `4624` success separates routine scanning from actual compromise.
- **Cloud cost discipline:** Deallocating the honeypot VM immediately after testing kept the entire Azure lab at `$0` out-of-pocket cost.
