# 🔍 Log'n Pacific - Threat Hunt Investigation Report

<img width="683" height="1024" alt="image" src="https://github.com/user-attachments/assets/51eb5943-99d9-4c92-8caa-b5497c82df38" />

## 📋 Executive Summary

Between December 3rd and 4th, 2025, I identified an attacker who gained access to our network and systematically exfiltrated sensitive HR and financial documents from two endpoints. The attack started on a workstation called `sys1-dept`, and within 24 hours, the attacker had moved laterally to a server (`main1-srvr`) to grab even more data.

What makes this one particularly concerning is how deliberate the whole operation was. The attacker knew exactly what they were looking for - bonus matrices, payout summaries, employee evaluations - and they took steps to clean up after themselves by wiping PowerShell logs.

| 📌 Key Details | Value |
|----------------|-------|
| **Attack Window** | December 3-4, 2025 |
| **Systems Compromised** | sys1-dept (workstation), main1-srvr (server) |
| **Attacker's IP** | 192.168.0.110 |
| **Exfil Destination** | 54.83.21.156 (httpbin.org) |

---

## 🎯 How the Attack Unfolded

<img width="1845" height="166" alt="image" src="https://github.com/user-attachments/assets/e614c70d-77da-4b33-a4b2-97a94499275f" />

### 💻 Initial Compromise on sys1-dept

Everything kicked off on December 3rd at around 06:27 UTC. Someone on `sys1-dept` ran a PowerShell script called `PayrollSupportTool.ps1` from their Downloads folder. The name alone suggests this was likely a social engineering play - who wouldn't open something that sounds work-related?

The exact command I found:
```powershell
"powershell.exe" -ExecutionPolicy Bypass -File C:\Users\5y51-D3p7\Downloads\PayrollSupportTool.ps1
```

> ⚠️ The `-ExecutionPolicy Bypass` flag is a dead giveaway that something dodgy is going on. Legitimate tools rarely need to bypass security policies.

I traced this back to the initiating process with unique ID `102533274790396713`.

### 🔎 Reconnaissance

Right after execution, the attacker ran the classic:
```powershell
"whoami.exe" /all
```

This tells them everything about the current user's privileges, group memberships, and what they can access. It's textbook attacker behaviour - figure out what you're working with before doing anything else.

### 🔐 Setting Up Persistence

The attacker wasn't planning to leave anytime soon. I found two persistence mechanisms they set up:

1. **Registry Run Key** - Added an entry to auto-run on login:
   ```
   HKEY_CURRENT_USER\S-1-5-21-805396643-3920266184-3816603331-500\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
   ```

2. **Scheduled Task** - Created a task called `BonusReviewAssist` (again, sounds legitimate enough to not raise eyebrows)

### 📂 Accessing Sensitive Files

This is where it gets ugly. The attacker went straight for high-value targets. I identified access to `BonusMatrix_Draft_v3.xlsx` before the staging activity began.

Then I found these file accesses:

| ⏰ Time (UTC) | 📄 File | 🛠️ Application |
|--------------|---------|----------------|
| 2025-12-03T07:25:15.6288106Z | Employee_Evaluation_Summary.docx | Notepad |
| 2025-12-03T07:25:39.165Z | Approved_Payout_Summary.pdf | Adobe Reader |

I also spotted two other remote sessions accessing similar files during this window:
- **YE-HELPDESKTECH** - poking around employee-related files
- **YE-HRPLANNER** - accessing sensitive payout documents

Whether these are compromised accounts or the same attacker using different credentials, it's worth investigating further.

### 📦 Packaging the Loot

Before exfiltrating, the attacker zipped everything into:
```
C:\Users\5y51-D3p7\Documents\Q4Candidate_Pack.zip
```

### 🌐 Command & Control and Exfiltration

I traced the network connections and found:
- **First outbound connection:** 2025-12-03T06:27:31.1857946Z
- **Data exfiltration timestamp:** 2025-12-03T07:26:28.5959592Z

### 🧹 Covering Their Tracks

Here's where the attacker got sloppy - or maybe just ran out of time. They tried to clear the PowerShell logs with:
```powershell
"wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational
```

But they didn't clear everything, which is how I pieced this together in the first place.

---

## 🔀 Lateral Movement to main1-srvr

The next day (December 4th), I discovered the attacker had pivoted to `main1-srvr`. The pattern was almost identical.

**Timeline I reconstructed:**

| ⏰ Time (UTC) | 🎬 Action |
|--------------|-----------|
| 2025-12-04T03:11:58.6027696Z | Initiating process created (foothold established) |
| 03:12:35 | Ran `whoami /all` again |
| 03:13:35 | Opened `BonusMatrix_Q4_Approved.xlsx` |
| 03:14:03 | Opened `Scorecard_JavierR.txt` |

The remote session came from device `YE-FINANCEREVIE` at IP `192.168.0.110` - same attacker IP I saw on the first system.

### 📁 Second Round of Data Staging

On the server, I found they created an archive at:
```
C:\Users\Main1-Srvr\Documents\InternalReferences\ArchiveBundles\YearEnd_ReviewPackage_2025.zip
```

Staging timestamp: `2025-12-04T03:15:29.2597235Z`

### 📤 Final Exfiltration

Less than 20 seconds after creating the archive, data was sent out. I captured the following from network telemetry:

| Field | Value |
|-------|-------|
| **Time** | 2025-12-04T03:15:48.3479532Z |
| **Destination IP** | 54.83.21.156 |
| **Destination URL** | httpbin.org |
| **Port** | 443 |
| **Process** | powershell.exe |

> 💡 Using httpbin.org is interesting - it's a legitimate service often used for testing HTTP requests. Smart choice for blending in with normal traffic.

---

## 🚩 Complete Flag Summary

| # | Finding | Value |
|---|---------|-------|
| 1 | Compromised device | `sys1-dept` |
| 2 | Attacker's IP address | `192.168.0.110` |
| 3 | Malicious script execution | `"powershell.exe" -ExecutionPolicy Bypass -File C:\Users\5y51-D3p7\Downloads\PayrollSupportTool.ps1` |
| 4 | Reconnaissance command | `"whoami.exe" /all` |
| 5 | Sensitive file accessed before staging | `BonusMatrix_Draft_v3.xlsx` |
| 6 | Initiating unique process ID | `102533274790396713` |
| 7 | First outbound connection timestamp | `2025-12-03T06:27:31.1857946Z` |
| 8 | Registry persistence key | `HKEY_CURRENT_USER\S-1-5-21-805396643-3920266184-3816603331-500\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` |
| 9 | Scheduled task name | `BonusReviewAssist` |
| 10 | Remote session user (employee files) | `YE-HELPDESKTECH` |
| 11 | Remote session user (payout files) | `YE-HRPLANNER` |
| 12 | Employee file access timestamp | `2025-12-03T07:25:15.6288106Z` |
| 13 | Unauthorized sensitive file access timestamp | `2025-12-03T07:25:39.165Z` |
| 14 | Staged zip file path | `C:\Users\5y51-D3p7\Documents\Q4Candidate_Pack.zip` |
| 15 | Outbound exfiltration timestamp | `2025-12-03T07:26:28.5959592Z` |
| 16 | Anti-forensics command | `"wevtutil.exe" cl Microsoft-Windows-PowerShell/Operational` |
| 17 | Second compromised machine | `main1-srvr` |
| 18 | Initiating process creation time (main1-srvr) | `2025-12-04T03:11:58.6027696Z` |
| 19 | Remote session device (scorecard access) | `YE-FINANCEREVIE` |
| 20 | Archived file full path | `C:\Users\Main1-Srvr\Documents\InternalReferences\ArchiveBundles\YearEnd_ReviewPackage_2025.zip` |
| 21 | Staging activity timestamp | `2025-12-04T03:15:29.2597235Z` |
| 22 | Final exfiltration IP | `54.83.21.156` |

---

## 🛡️ Indicators of Compromise

### 🌐 Network IOCs

| IOC | Type | Notes |
|-----|------|-------|
| 192.168.0.110 | Internal IP | Attacker's source for RDP sessions |
| 54.83.21.156 | External IP | Exfiltration endpoint |
| httpbin.org | Domain | C2/Exfil destination |

### 📄 File IOCs

| Filename | Location | Purpose |
|----------|----------|---------|
| PayrollSupportTool.ps1 | Downloads folder | Initial payload |
| Q4Candidate_Pack.zip | sys1-dept Documents | Staged data |
| YearEnd_ReviewPackage_2025.zip | main1-srvr InternalReferences\ArchiveBundles | Staged data |
| BonusMatrix_Draft_v3.xlsx | sys1-dept | Targeted sensitive file |
| BonusMatrix_Q4_Approved.xlsx | main1-srvr DepartmentReviews | Targeted sensitive file |

### 🔧 Persistence Artifacts

- **Scheduled Task:** `BonusReviewAssist`
- **Registry Key:** `HKEY_CURRENT_USER\S-1-5-21-805396643-3920266184-3816603331-500\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`

---

## ⚔️ MITRE ATT&CK Mapping

<img width="1755" height="618" alt="image" src="https://github.com/user-attachments/assets/5022ea1c-85bd-460b-a15f-3f64f4f1910d" />


| Technique | ID |
|-----------|----|
| User Execution: Malicious File | T1204.002 |
| Command and Scripting Interpreter: PowerShell | T1059.001 |
| Boot or Logon Autostart Execution: Registry Run Keys | T1547.001 |
| Scheduled Task/Job: Scheduled Task | T1053.005 |
| Indicator Removal: Clear Windows Event Logs | T1070.001 |
| System Owner/User Discovery | T1033 |
| Account Discovery | T1087 |
| File and Directory Discovery | T1083 |
| Remote Services | T1021 |
| Data Staged: Local Data Staging | T1074.001 |
| Archive Collected Data: Archive via Utility | T1560.001 |
| Exfiltration Over C2 Channel | T1041 |

---

## 🚨 Recommendations

### 🔴 Immediate Actions
1. Pull `sys1-dept` and `main1-srvr` off the network
2. Block 192.168.0.110 and 54.83.21.156 at the perimeter
3. Kill the `BonusReviewAssist` scheduled task
4. Remove that registry run key
5. Force password resets for any account that touched these systems

### 🟠 This Week
- Image both machines for proper forensic analysis
- Pull RDP logs for the last 30 days and look for other 192.168.0.110 connections
- Figure out how `PayrollSupportTool.ps1` got onto that machine in the first place (email attachment? USB? Download?)
- Check if YE-HELPDESKTECH, YE-HRPLANNER, and YE-FINANCEREVIE are legitimate users or compromised accounts

### 🟢 Going Forward
- PowerShell logging needs to be bulletproof - Script Block Logging, Module Logging, the works
- Application whitelisting would have stopped this at step one
- Network segmentation between workstations and servers
- DLP controls on sensitive file shares
- Regular threat hunts - this sat undetected for at least a day

---

## 📝 Conclusion

This was a targeted attack. The attacker knew what files to look for, moved methodically between systems, and attempted to cover their tracks. The fact that they used legitimate-sounding filenames (`PayrollSupportTool`, `BonusReviewAssist`) and a common testing service (httpbin.org) shows a level of planning that goes beyond opportunistic hacking.

I identified all 22 investigation flags, giving full visibility into the attack chain from initial compromise to final exfiltration. The data that was exfiltrated includes sensitive employee evaluations, bonus information, and financial documents - this could have regulatory implications depending on what exactly was in those files.

**Priority one is containment. Priority two is figuring out how they got that initial script onto the workstation.**

---

**Analyst:** Chukwuebuka Okorie  
**Date:** February 4, 2026  
**Classification:** Internal Use Only

---

## 🔑 Cipher Key

```
U3RvpHBIZCBJdA==
```

<img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/71d21b83-d312-45e7-9453-bc2e055567cf" />
