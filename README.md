# Microsoft Sentinel Threat Detection & SIEM Lab

A cloud SIEM and detection engineering lab built from scratch in Microsoft Azure. Instead of using sample datasets or default alert templates, I deployed an exposed Windows 10 honeypot VM, streamed host telemetry through the Azure Monitor Agent (AMA), ran real attacks from Kali Linux, wrote 6 custom KQL analytics rules mapped to MITRE ATT&CK, built a 3-widget SOC workbook, and wired up a serverless Azure Logic App for automated triage comments.

## Architecture

```text
 [ Public Internet Scanners ]                 [ External Kali Linux ]
              │                                          │
              └────────────────────┬─────────────────────┘
                                   ▼ Inbound TCP 3389 (RDP)
                   [ Windows 10 Honeypot: vm-honeypot ]
                   (Public IP: 104.208.94.95 | East Asia)
                                   │
                                   ▼ Azure Monitor Agent (DCR: AllEvents)
[ Entra ID SigninLogs ] ──► [ Log Analytics Workspace ] ──► [ Microsoft Sentinel ]
                              (law-sentinel-lab-01)                   │
                                                                      ▼
                                                            [ 6 Custom KQL Rules ]
                                                                      │
                                   ┌──────────────────────────────────┴──────────────────────────────────┐
                                   ▼                                                                     ▼
                     [ Visual Investigation Graph ]                                       [ Azure Logic App Playbook ]
                                                                                         (playbook-incident-auto-triage)
```

## Lab Environment

| Component | Configuration |
| :--- | :--- |
| **Subscription & Region** | Azure for Students, `rg-sentinel-lab` in `East Asia` (chosen to avoid `East US` student quota limits) |
| **SIEM & Workspace** | Microsoft Sentinel on Log Analytics Workspace `law-sentinel-lab-01` |
| **Telemetry Agent** | Azure Monitor Agent (AMA) with Data Collection Rule `dcr-windows-security-events` (`AllEvents`) |
| **Honeypot VM** | Windows 10 Pro (`vm-honeypot`, `Standard_B2ats_v2`), RDP 3389 exposed via NSG, guest firewall disabled via `Set-NetFirewallProfile` |
| **Attacker Host** | Kali Linux (`Nmap`, `THC-Hydra`) |
| **SOAR** | Azure Logic Apps (Consumption tier) |

## Attack Simulation & Telemetry Verification

I ran a 4-stage attack chain and verified raw logs in Sentinel before building any alert rules:

1. **Reconnaissance & RDP Brute Force (`T1110.001`):** Scanned port 3389 with `nmap -Pn -p 3389 104.208.94.95` and ran `hydra -t 1 -V -l administrator -P passwords.txt rdp://104.208.94.95` from Kali Linux. Verified Event ID `4625` arriving in `SecurityEvent` with status `0xc0000064`.
2. **Backdoor Account & Admin Elevation (`T1136.001`, `T1098`):** Created a local user and added it to `Administrators` (`net user backdoor_guest ... /add` and `net localgroup administrators backdoor_guest /add`). Verified Event IDs `4720` and `4732`.
3. **Obfuscated PowerShell (`T1059.001`):** Ran a hidden Base64-encoded PowerShell payload (`powershell -nop -w hidden -enc ...`).
4. **Log Clearing (`T1070.001`):** Executed `wevtutil cl Security` to trigger Windows Audit Log Cleared (Event ID `1102`).

![Raw Telemetry Verified](screenshots/08_sentinel_kql_raw_attack_telemetry_verified.png)
*Raw Event ID 4625 brute-force telemetry verified in Sentinel KQL before rule deployment.*

## Custom KQL Detection Rules

All 6 scheduled rules live in [`kql-rules/`](kql-rules/) and include Host, Account, and IP entity mappings for automatic graph correlation.

### 1. Potential RDP Brute Force (`T1110.001` — Medium)
Default queries fire constantly on local Windows noise (DCOM, RPC, loopback). Filtering out `-`, `127.0.0.1`, and `::1` removed local noise while keeping external attacks visible:

```kql
SecurityEvent
| where TimeGenerated >= ago(1h)
| where EventID == 4625
| where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
| summarize FailedCount = count(), StartTime = min(TimeGenerated), EndTime = max(TimeGenerated)
    by Computer, Account, IpAddress
| where FailedCount >= 3
| extend HostName = tostring(split(Computer, ".")[0])
```

### 2. Brute Force Followed by Successful Logon (`T1110` + `T1078` — High)
Alerting on failed logins alone creates alert fatigue. This rule joins 3+ failed logons (`4625`) with a subsequent successful logon (`4624`) from the same external IP where `SuccessTime >= LastFail` to isolate actual compromise:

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

### 3–6. Persistence, Execution, Evasion & Cloud Identity
- **Local Account Created / Added to Admins (`T1136.001`, `T1098` — High):** Alerts on Event IDs `4720` and `4732` ([`rule3_account_creation_persistence.kql`](kql-rules/rule3_account_creation_persistence.kql)).
- **Obfuscated PowerShell (`T1059.001` — Medium):** Flags `-enc`, `-encodedcommand`, `-w hidden`, `downloadstring`, `iex`, and `bypass` in command lines ([`rule4_powershell_obfuscated.kql`](kql-rules/rule4_powershell_obfuscated.kql)).
- **Security Event Log Cleared (`T1070.001` — High):** Alerts immediately on Event ID `1102` ([`rule5_log_cleared_defense_evasion.kql`](kql-rules/rule5_log_cleared_defense_evasion.kql)).
- **Entra ID Impossible Travel (`T1078.004` — Medium):** Checks `SigninLogs` for successful sign-ins (`ResultType == 0`) from more than one country within 2 hours ([`rule6_impossible_travel.kql`](kql-rules/rule6_impossible_travel.kql)).

## MITRE ATT&CK Coverage

| Tactic | Technique | Rule | Data Source | Severity |
| :--- | :--- | :--- | :--- | :--- |
| Credential Access | `T1110.001` | Potential RDP Brute Force Attack | `SecurityEvent` (4625) | Medium |
| Initial Access | `T1078` | Brute Force Success Correlation | `SecurityEvent` (4625 + 4624) | High |
| Persistence | `T1136.001` | Suspicious Local Account Created | `SecurityEvent` (4720) | High |
| Privilege Escalation | `T1098` | Local Admin Group Member Added | `SecurityEvent` (4732) | High |
| Execution | `T1059.001` | Obfuscated PowerShell Execution | `SecurityEvent` (4688, 4104) | Medium |
| Defense Evasion | `T1070.001` | Security Event Log Cleared | `SecurityEvent` (1102) | High |
| Initial Access | `T1078.004` | Entra ID Impossible Travel | `SigninLogs` | Medium |

## Incident Triage, Workbook & SOAR Playbook

### Visual Graph Investigation
Triggered incidents mapped `vm-honeypot`, `labadmin`, and the backdoor account `hacker_persist` directly in Sentinel's Investigation Graph, making it fast to trace who created the account and elevated its privileges without manually pivoting across tables.

![Investigation Graph](screenshots/16_sentinel_investigation_graph_hero.png)

### SOC Operations Workbook
Built a 3-widget workbook ([`workbook/soc_operations_dashboard.kql`](workbook/soc_operations_dashboard.kql)) showing failed logons over time, top targeted accounts, and a geospatial map using `geo_info_from_ip_address(IpAddress)`.

![SOC Workbook Charts](screenshots/17a_sentinel_soc_workbook_dashboard_charts.png)
![SOC Workbook Map](screenshots/17b_sentinel_soc_workbook_dashboard_map.png)

### Azure Logic App Playbook
Deployed `playbook-incident-auto-triage` on the Consumption tier. Whenever Sentinel creates a new incident, the playbook uses the `Incident ARM ID` to post a structured L1 triage checklist onto the incident timeline ([`soar-playbook/README.md`](soar-playbook/README.md)).

![Logic App SOAR Playbook](screenshots/23_logic_app_soar_playbook_designer.png)

## Lab vs. Production Notes

| Area | This Lab | Production Environment |
| :--- | :--- | :--- |
| **Network Exposure** | Public RDP open on a single VM for honeypot traffic | Zero public RDP; Azure Bastion or VPN behind segmented VNets |
| **Endpoint Telemetry** | AMA collecting Windows `SecurityEvent` | AMA + Sysmon + Microsoft Defender for Endpoint (MDE) |
| **Rule Management** | Authored manually in the Sentinel portal | Detection-as-Code versioned in Git and deployed via CI/CD |
| **SOAR Actions** | Auto-posts triage comments on new incidents | Enriches via Threat Intel APIs, revokes Entra ID sessions, blocks IPs with analyst approval |
| **Cost Control** | Student credits + manual VM shutdown ($0 spent) | Commitment tiers, Basic Logs for noisy sources, cold export to ADLS |

## Repository Structure

```text
├── README.md
├── kql-rules/          # 6 standalone KQL analytics rules
├── workbook/           # SOC operations workbook queries
├── soar-playbook/      # Azure Logic App triage playbook notes
└── screenshots/        # 24 lab verification screenshots (01–23)
```

## Key Takeaways

- **Filtering noise matters more than writing clever queries.** Excluding empty IPs and loopback addresses eliminated most false positives immediately.
- **Joining failures with successes (`4625` + `4624`)** separates background internet scanning from an actual account compromise.
- **Deallocating VMs after testing** kept the entire Azure lab at $0 out-of-pocket cost.
