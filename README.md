# 🛡️ Log'n Pacific — Threat Hunt Investigation
<img width="683" height="1024" alt="image" src="https://github.com/user-attachments/assets/568e5f8d-5c11-42ef-ba3a-af3c8c5acf45" />

## Executive Summary

**Analyst:** Chukwuebuka Okorie

**Investigation Period:** 3rd – 4th December 2025

**Report Date:** February 2026

**Classification:** Internal Management Use Only


## 📋 What Happened

Between 3 and 4 December 2025, a threat actor gained unauthorised access to two internal systems at Log'n Pacific and deliberately targeted sensitive HR and financial documents. Within approximately 24 hours, the attacker moved from a workstation to a server, collected employee evaluations, bonus matrices, and payout summaries, packaged them into archives, and sent them to an external server outside the organisation's control.

This was not opportunistic. The attacker knew exactly what they were looking for, used file and task names designed to look legitimate, and attempted to wipe their activity logs before leaving. All 22 investigation flags were identified, providing complete visibility into the attack from initial access through to final exfiltration.


## ⚡ At a Glance

| Item | Detail |
|---|---|
| **Attack Window** | 3–4 December 2025 |
| **Systems Affected** | 2 — `sys1-dept` (workstation), `main1-srvr` (server) |
| **Compromised Account** | `5y51-d3p7` |
| **Attacker IP** | `192.168.0.110` (internal origin) |
| **Data Targeted** | Bonus matrices, employee evaluations, payout summaries, scorecards |
| **Data Confirmed Exfiltrated** | ✅ Yes — sent to external IP `54.83.21.156` |
| **Attacker Entry Method** | Malicious script disguised as a payroll support tool |
| **Evidence Tampering** | ⚠️ Yes — attacker deleted PowerShell activity logs before leaving |


## 🗺️ How the Attack Unfolded

**Stage 1 — Getting In:** On 3 December at 06:27 UTC, a malicious PowerShell script named `PayrollSupportTool.ps1` was executed on `sys1-dept` under a compromised account. The name was deliberately chosen to resemble a legitimate workplace tool. The script bypassed the system's security policy and handed the attacker control of the machine.

**Stage 2 — Checking Access:** The attacker immediately ran a command to discover exactly what privileges and group memberships the compromised account had — a standard technique used to understand what is accessible before going further.

**Stage 3 — Ensuring Return Access:** Two persistence mechanisms were installed to guarantee the attacker could return even if initially detected: a hidden registry entry that runs automatically at login, and a scheduled task named `BonusReviewAssist`.

**Stage 4 — Stealing Data:** The attacker accessed bonus matrices, employee evaluations, and approved payout summaries. Two additional remote sessions (`YE-HELPDESKTECH` and `YE-HRPLANNER`) were also observed accessing similar files during this window and may themselves be compromised accounts.

**Stage 5 — Packaging and Exfiltrating:** All targeted files were compressed into a single archive and sent externally via HTTPS, using a legitimate-looking web service (httpbin.org) to disguise the outbound traffic as routine activity.

**Stage 6 — Covering Tracks:** Before leaving, the attacker cleared the PowerShell activity logs. However, they did not clear all logs — which is what made this investigation possible.

**Stage 7 — Lateral Movement:** On 4 December, the attacker repeated the same process on a second system (`main1-srvr`), accessing further financial documents, staging them into a second archive, and exfiltrating everything to the same external IP within seconds of packaging.


## 🔎 Detailed Findings & Evidence

The following section documents all 22 confirmed findings. Each entry includes the flag value, a plain-language explanation, the KQL query used to uncover it, and a space for supporting screenshot evidence.


### 🚩 Flag 1 — First Compromised Device

**Finding:** `sys1-dept`

**What this means:** This was the first machine the attacker accessed. Identifying it allowed the full attack chain to be traced forward from this starting point.

**KQL Used:**
```kql
DeviceProcessEvents
| where AccountName == "5y51-d3p7"
| sort by Timestamp asc
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

> 📸 **Evidence — Flag 1:**
> <img width="1291" height="362" alt="image" src="https://github.com/user-attachments/assets/a6b0d64a-cd8e-441f-ba16-c0aca7f3bb48" />


### 🚩 Flag 2 — Attacker IP Address

**Finding:** `192.168.0.110`

**What this means:** This is the internal IP address the attacker used to remotely connect to both compromised machines. Any other systems this IP connected to also need to be reviewed as part of containment.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "sys1-dept"
| where AccountName == "5y51-d3p7"
| where isnotempty(InitiatingProcessRemoteSessionIP)
| project Timestamp, AccountName, InitiatingProcessRemoteSessionIP
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 2:**
> <img width="1264" height="411" alt="image" src="https://github.com/user-attachments/assets/89b6f3fd-83ee-47ac-873a-6872b484bc5e" />


### 🚩 Flag 3 — Malicious Script Execution

**Finding:** `"powershell.exe" -ExecutionPolicy Bypass -File C:\Users\5y51-D3p7\Downloads\PayrollSupportTool.ps1`

**What this means:** This was the initial attack command. The script deliberately bypassed Windows security settings and its name was crafted to look like a routine payroll tool. Legitimate software virtually never needs to bypass security policies this way.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "sys1-dept"
| where FileName == "powershell.exe" or InitiatingProcessFileName == "powershell.exe"
| where ProcessCommandLine contains "Downloads" or ProcessCommandLine contains "Users"
| project Timestamp, AccountName, FileName, ProcessCommandLine, FolderPath
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 3:**
> <img width="1297" height="399" alt="image" src="https://github.com/user-attachments/assets/36737fdd-6161-42de-84ec-3a62ecad06ec" />


### 🚩 Flag 4 — Reconnaissance Command

**Finding:** `"whoami.exe" /all`

**What this means:** Immediately after gaining access, the attacker ran a command to find out exactly what permissions the compromised account had. This is a standard first move — mapping out what is accessible before going further.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "sys1-dept"
| where AccountName == "5y51-d3p7"
| where FileName in ("whoami.exe", "hostname.exe", "ipconfig.exe", "net.exe", "qwinsta.exe",
    "tasklist.exe", "systeminfo.exe", "query.exe", "nltest.exe", "cmdkey.exe")
| project Timestamp, AccountName, FileName, ProcessCommandLine
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 4:**
> <img width="1301" height="297" alt="image" src="https://github.com/user-attachments/assets/3c26321e-9619-4ff7-818c-519db4af3566" />


### 🚩 Flag 5 — First Sensitive File Accessed

**Finding:** `BonusMatrix_Draft_v3.xlsx`

**What this means:** The first high-value file accessed was a bonus matrix spreadsheet. This confirms from the outset that the attack was financially motivated and targeted rather than casual browsing.

**KQL Used:**
```kql
DeviceFileEvents
| where DeviceName == "sys1-dept"
| where InitiatingProcessAccountName == "5y51-d3p7"
| project Timestamp, ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 5:**
> <img width="1253" height="300" alt="image" src="https://github.com/user-attachments/assets/1adc3f5a-fc87-4be4-a1ae-317704e05530" />


### 🚩 Flag 6 — Initiating Process ID

**Finding:** `2533274790396713`

**What this means:** This unique identifier links the archive creation activity directly back to the original malicious script, confirming that the file packaging was part of the same attack rather than an unrelated event.

**KQL Used:**
```kql
DeviceFileEvents
| where FileName == "Q4Candidate_Pack.zip" or FileName == "export_stage.zip"
| project TimeGenerated, ActionType, DeviceName, FileName, InitiatingProcessUniqueId, DeviceId
```

> 📸 **Evidence — Flag 6:**
> <img width="1299" height="151" alt="image" src="https://github.com/user-attachments/assets/3f55b64c-3c2f-417f-85de-e91477a57058" />


### 🚩 Flag 7 — First Outbound Connection Timestamp

**Finding:** `2025-12-03T06:27:31.1857946Z`

**What this means:** The first external network connection was made within seconds of the malicious script being executed, confirming the script was designed to immediately establish communication with an attacker-controlled server upon running.

**KQL Used:**
```kql
DeviceNetworkEvents
| where DeviceName == "sys1-dept"
| where InitiatingProcessFileName =~ "powershell.exe"
| where RemoteIPType == "Public" or RemoteUrl has "example.com"
| project Timestamp, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessCommandLine
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 7:**
> <img width="1282" height="225" alt="image" src="https://github.com/user-attachments/assets/bd3114f3-26a3-488f-890e-15df2ec613b1" />


### 🚩 Flag 8 — Registry Persistence Key

**Finding:** `HKEY_CURRENT_USER\S-1-5-21-805396643-3920266184-3816603331-500\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`

**What this means:** The attacker modified a core part of the Windows operating system to ensure their malicious process restarted automatically every time the compromised user logged in. This registry key must be removed as part of containment.

**KQL Used:**
```kql
DeviceRegistryEvents
| where DeviceName == "sys1-dept"
| where RegistryKey has @"CurrentVersion\Run"
| where InitiatingProcessAccountName == "5y51-d3p7"
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 8:**
> <img width="1291" height="331" alt="image" src="https://github.com/user-attachments/assets/643eeb9c-cd99-44cd-be17-b87858d8b8de" />


### 🚩 Flag 9 — Scheduled Task Name

**Finding:** `BonusReviewAssist`

**What this means:** A second persistence mechanism was created as a scheduled task, under a name deliberately designed to look like a legitimate year-end HR process. This would allow the attacker to maintain access on a recurring schedule even after a reboot.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "sys1-dept"
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine has "/create"
| project Timestamp, ProcessCommandLine, AccountName
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 9:**
> <img width="1295" height="268" alt="image" src="https://github.com/user-attachments/assets/2e949fca-360c-4eec-9eba-d931844b6dd7" />


### 🚩 Flag 10 — Remote Session Account (Employee Files)

**Finding:** `YE-HELPDESKTECH`

**What this means:** A remote session from `YE-HELPDESKTECH` was observed accessing employee-related files during the attack window. This account requires investigation to determine whether it is a legitimate user, a compromised account, or the attacker operating under a different identity.

**KQL Used:**
```kql
DeviceFileEvents
| where DeviceName == "sys1-dept"
| where FileName has_any ("employee", "Employee", "scorecard", "Scorecard", "Review", "Bonus", "HR")
| where InitiatingProcessRemoteSessionDeviceName != ""
| project Timestamp, FileName, FolderPath, InitiatingProcessRemoteSessionDeviceName,
    InitiatingProcessRemoteSessionIP
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 10:**
> <img width="1303" height="279" alt="image" src="https://github.com/user-attachments/assets/683fc341-3cec-4e44-a4ed-9a3d15ec3d49" />


### 🚩 Flag 11 — Remote Session Account (Payout Files)

**Finding:** `YE-HRPLANNER`

**What this means:** A second suspicious remote session from `YE-HRPLANNER` was observed accessing payout documents during the same window. Like `YE-HELPDESKTECH`, this account should be treated as potentially compromised until verified.

**KQL Used:**
```kql
DeviceFileEvents
| where DeviceName == "sys1-dept"
| where InitiatingProcessRemoteSessionDeviceName != ""
| summarize Files=make_set(FileName) by InitiatingProcessRemoteSessionDeviceName
```

> 📸 **Evidence — Flag 11:**
> <img width="1301" height="246" alt="image" src="https://github.com/user-attachments/assets/ad5ea848-4497-4761-8a4f-e3dfad210f38" />


### 🚩 Flag 12 — Employee File Access Timestamp

**Finding:** `2025-12-03T07:25:15.6288106Z`

**What this means:** This is the precise moment employee evaluation documents were first accessed, approximately one hour after the attacker established their foothold. This timestamp is a key anchor point in the full attack timeline.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "sys1-dept"
| where ProcessCommandLine has_any ("Review", "PerformanceReview", "CorpHR")
| project Timestamp, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 12:**
> <img width="1301" height="248" alt="image" src="https://github.com/user-attachments/assets/5d0b1bce-a8c9-45db-9f6b-85739a4bdc6d" />


### 🚩 Flag 13 — Unauthorised Sensitive File Access Timestamp

**Finding:** `2025-12-03T07:25:39.165Z`

**What this means:** Twenty-four seconds after the employee evaluation was accessed, the attacker opened `Approved_Payout_Summary.pdf`. This tight sequence confirms the attacker was systematically working through a list of targeted files.

**KQL Used:**
```kql
DeviceEvents
| where DeviceName == "sys1-dept"
| where ActionType == "SensitiveFileRead"
| project Timestamp, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountName
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 13:**
> <img width="1222" height="252" alt="image" src="https://github.com/user-attachments/assets/c8d9b979-a308-465f-9e9f-6d13f94182bf" />


### 🚩 Flag 14 — Staged Archive File Path

**Finding:** `C:\Users\5y51-D3p7\Documents\Q4Candidate_Pack.zip`

**What this means:** Before exfiltrating, the attacker compressed all targeted files into a single archive. The name `Q4Candidate_Pack.zip` was chosen to look like routine recruitment material, a deliberate attempt to blend in.

**KQL Used:**
```kql
DeviceEvents
| where DeviceName == "sys1-dept"
| where ActionType == "SensitiveFileRead"
| project Timestamp, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountName
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 14:**
> <img width="1274" height="248" alt="image" src="https://github.com/user-attachments/assets/33becfc2-d0a8-4c54-b9f8-36ad62b37c84" />


### 🚩 Flag 15 — Exfiltration Timestamp

**Finding:** `2025-12-03T07:26:28.5959592Z`

**What this means:** Less than one minute after the archive was created, data was sent outside the organisation. The speed of this step suggests the exfiltration was automated as part of the original malicious script.

**KQL Used:**
```kql
DeviceNetworkEvents
| where DeviceName == "sys1-dept"
| where InitiatingProcessFileName =~ "powershell.exe"
| where RemoteUrl has "httpbin"
| project Timestamp, RemoteIP, RemotePort, RemoteUrl, ActionType
```

> 📸 **Evidence — Flag 15:**
> <img width="1164" height="266" alt="image" src="https://github.com/user-attachments/assets/90f69453-228c-48f1-883c-84917ffb8898" />


### 🚩 Flag 16 — Anti-Forensics Command

**Finding:** `"wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational`

**What this means:** Before leaving, the attacker ran a command to delete the PowerShell activity logs, an attempt to erase all record of their actions. They did not clear every available log, which is what made this investigation possible.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "sys1-dept"
| where FileName =~ "wevtutil.exe"
| project Timestamp, FileName, ProcessCommandLine, AccountName
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 16:**
> <img width="1119" height="271" alt="image" src="https://github.com/user-attachments/assets/c1ac8ffe-410b-46a0-97f2-c723d38f8889" />


### 🚩 Flag 17 — Second Compromised Machine

**Finding:** `main1-srvr`

**What this means:** Using known attacker behaviours as a search template across the wider environment, a second compromised system was identified. The attacker had moved laterally from the original workstation to an internal server, extending the breach significantly.

**KQL Used:**
```kql
DeviceProcessEvents
| where Timestamp between (datetime(2025-12-01) .. datetime(2025-12-05))
| where ProcessCommandLine has_any ("PayrollSupportTool", "Compress-Archive", "wevtutil cl", "BonusReviewAssist")
    or (FileName == "whoami.exe" and ProcessCommandLine has "/all")
| where DeviceName != "sys1-dept"
| project Timestamp, DeviceName, FileName, ProcessCommandLine
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 17:**
> <img width="1251" height="285" alt="image" src="https://github.com/user-attachments/assets/39fdf342-3bfa-40e2-89e1-130db7dd2160" />


### 🚩 Flag 18 — Foothold Established on Second Machine

**Finding:** `2025-12-04T03:11:58.6027696Z`

**What this means:** This is when the attacker established their presence on `main1-srvr`  approximately 21 hours after first compromising `sys1-dept`. The gap suggests the attacker may have paused deliberately before continuing.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "main1-srvr"
| where Timestamp between (datetime(2025-12-03) .. datetime(2025-12-05))
| project Timestamp, FileName, ProcessCommandLine, InitiatingProcessCreationTime
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 18:**
> <img width="1197" height="393" alt="image" src="https://github.com/user-attachments/assets/cfd40599-ce1f-406e-9f01-9661d08111b0" />


### 🚩 Flag 19 — Remote Session Device (Scorecard Access)

**Finding:** `YE-FINANCEREVIE`

**What this means:** The session used to access scorecard documents on `main1-srvr` originated from `YE-FINANCEREVIE`  using the same attacker IP (`192.168.0.110`) seen on the first machine. This confirms the same threat actor was responsible for both intrusions.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "main1-srvr"
| where ProcessCommandLine has "Scorecard"
```

> 📸 **Evidence — Flag 19:**
> <img width="1106" height="451" alt="image" src="https://github.com/user-attachments/assets/db929157-2bfc-4606-858b-327e7c76e2e7" />


### 🚩 Flag 20 — Second Staged Archive Path

**Finding:** `C:\Users\Main1-Srvr\Documents\InternalReferences\ArchiveBundles\YearEnd_ReviewPackage_2025.zip`

**What this means:** A second archive was created on `main1-srvr` to package the stolen documents. The file was buried several folders deep, another deliberate attempt to avoid detection during casual review.

**KQL Used:**
```kql
DeviceFileEvents
| where DeviceName == "main1-srvr"
| where FileName has_any (".zip", ".rar", ".7z", "archive")
| project Timestamp, FileName, FolderPath, ActionType
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 20:**
> <img width="1044" height="312" alt="image" src="https://github.com/user-attachments/assets/5ac11378-d11f-44fe-9a3e-eeb59b9eaf96" />


### 🚩 Flag 21 — Staging Timestamp (Second Machine)

**Finding:** `2025-12-04T03:15:29.2597235Z`

**What this means:** The archive on `main1-srvr` was created just over three minutes after the attacker established their foothold, demonstrating how efficiently they were able to repeat the same process on a second machine.

**KQL Used:**
```kql
DeviceFileEvents
| where DeviceName == "main1-srvr"
| where FileName has_any (".zip", ".rar", ".7z", "archive")
| project Timestamp, FileName, FolderPath, ActionType
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 21:**
> <img width="1264" height="155" alt="image" src="https://github.com/user-attachments/assets/5197015c-5d18-4e1d-98a4-967dba2b7954" />


### 🚩 Flag 22 — Final Exfiltration IP

**Finding:** `54.83.21.156`

**What this means:** This is the external IP address where all stolen data from both machines was sent. This IP should be blocked at the network perimeter immediately and reported to relevant authorities if regulatory obligations apply.

**KQL Used:**
```kql
DeviceNetworkEvents
| where DeviceName == "main1-srvr"
| where Timestamp between (datetime(2025-12-04T03:15:00Z) .. datetime(2025-12-04T04:00:00Z))
| project Timestamp, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName,
    InitiatingProcessCommandLine
| sort by Timestamp asc
```

> 📸 **Evidence — Flag 22:**
> <img width="1307" height="244" alt="image" src="https://github.com/user-attachments/assets/23e15db1-63ba-4cdb-86ad-12ea93adbf90" />


## 🧩 MITRE ATT&CK Technique Mapping

| Technique ID | Tactic | What the Attacker Did |
|---|---|---|
| T1204.002 | Execution | Tricked user into running a malicious script disguised as a payroll tool |
| T1059.001 | Execution | Used PowerShell with ExecutionPolicy Bypass to run commands |
| T1547.001 | Persistence | Added a registry Run key to survive reboots |
| T1053.005 | Persistence | Created a scheduled task (`BonusReviewAssist`) for recurring access |
| T1033 | Discovery | Ran `whoami` to identify the current user |
| T1087 | Discovery | Enumerated account privileges and group memberships |
| T1083 | Discovery | Browsed the file system to locate sensitive documents |
| T1021 | Lateral Movement | Used remote services to move from `sys1-dept` to `main1-srvr` |
| T1074.001 | Collection | Staged targeted files locally before exfiltration |
| T1560.001 | Collection | Compressed stolen files into ZIP archives |
| T1041 | Exfiltration | Exfiltrated data over HTTPS to an external IP |
| T1070.001 | Defence Evasion | Cleared PowerShell event logs using `wevtutil` |


## 🔴 Indicators of Compromise (IOCs)

### 🌐 Network

| Indicator | Type | Notes |
|---|---|---|
| `192.168.0.110` | Internal IP | Source IP for all attacker remote sessions on both machines |
| `54.83.21.156` | External IP | Final exfiltration destination for data from both systems |
| `httpbin.org` | Domain | Used to disguise exfiltration traffic as routine web activity |

### 📁 Files

| Filename | Location | Purpose |
|---|---|---|
| `PayrollSupportTool.ps1` | `C:\Users\5y51-D3p7\Downloads\` | Initial malicious payload |
| `Q4Candidate_Pack.zip` | `C:\Users\5y51-D3p7\Documents\` | Staged archive on first machine |
| `YearEnd_ReviewPackage_2025.zip` | `C:\Users\Main1-Srvr\Documents\InternalReferences\ArchiveBundles\` | Staged archive on second machine |
| `BonusMatrix_Draft_v3.xlsx` | `sys1-dept` | Targeted sensitive file |
| `BonusMatrix_Q4_Approved.xlsx` | `main1-srvr\DepartmentReviews` | Targeted sensitive file |

### ⚙️ Persistence Artifacts

| Type | Value |
|---|---|
| Scheduled Task | `BonusReviewAssist` |
| Registry Key | `HKEY_CURRENT_USER\S-1-5-21-805396643-3920266184-3816603331-500\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` |

### 👤 Accounts to Investigate

| Account | Reason |
|---|---|
| `5y51-d3p7` | Primary compromised account used throughout the attack |
| `YE-HELPDESKTECH` | Remote session observed accessing employee files during attack window |
| `YE-HRPLANNER` | Remote session observed accessing payout documents during attack window |
| `YE-FINANCEREVIE` | Remote session used on `main1-srvr` to access scorecard files |


## ✅ What Needs to Happen Now

### 🔥 Immediately
1. Isolate `sys1-dept` and `main1-srvr` from the network
2. Block `192.168.0.110` and `54.83.21.156` at the perimeter firewall
3. Remove the `BonusReviewAssist` scheduled task from both machines
4. Remove the malicious registry Run key
5. Force password resets for all accounts that interacted with either system

### 📅 This Week
- Forensically image both machines before any remediation begins
- Pull 30 days of remote access logs and search for any other connections from `192.168.0.110`
- Determine how `PayrollSupportTool.ps1` was delivered to the workstation (email, USB, download)
- Investigate whether `YE-HELPDESKTECH`, `YE-HRPLANNER`, and `YE-FINANCEREVIE` are legitimate users or attacker-controlled accounts

### 🔧 Longer Term
- Enable comprehensive PowerShell logging (Script Block Logging and Module Logging) across all endpoints
- Implement application whitelisting — this would have prevented the malicious script from ever running
- Introduce network segmentation between workstations and servers to slow any future lateral movement
- Deploy Data Loss Prevention (DLP) controls on sensitive file shares
- Establish a regular threat hunting schedule — this intrusion went undetected for over 24 hours


## 📝 Closing Note

This was a deliberate, targeted attack. The attacker moved methodically, used convincing filenames, and attempted to destroy evidence before leaving. The fact that they used legitimate-sounding names (`PayrollSupportTool`, `BonusReviewAssist`) and a common web service (httpbin.org) shows a level of planning that goes well beyond opportunistic hacking.

All 22 investigation flags were recovered, demonstrating the value of comprehensive logging across the environment. However, the 24-hour detection gap highlights the need for proactive controls before data can leave the network.

The exfiltrated data, employee evaluations, bonus information, and financial payout records; may carry regulatory implications depending on the data protection obligations applicable to Log'n Pacific. Legal and compliance teams should be consulted promptly.

**Analyst:** Chukwuebuka Okorie

**Date:** February 2026

**Classification:** Internal — Management Use Only
