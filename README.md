# Official [Cyber Range](http://joshmadakor.tech/cyber-range) Project

# Threat Hunt Report: Password Spray to Persistence and Lateral Movement

## Platforms and Languages Leveraged
- Windows Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)

## Scenario

**Help Desk Ticket #4451.** A finance employee, Mark Smith, reported that his workstation `npt-ws01` was "throwing login prompts all night" but seemed fine in the morning. My task was to decide whether this was nothing or a real intrusion, and if it was real, to reconstruct what happened, what the attacker touched, and where they went next.

### High-Level Hunt Plan

- **Check `DeviceLogonEvents`** for failed and successful logons from external IPs.
- **Check `DeviceProcessEvents`** for what the attacker ran after logging in.
- **Check `DeviceNetworkEvents`** for command and control (C2) traffic.
- **Check `DeviceFileEvents`** for dropped files in staging folders.
- **Check `DeviceRegistryEvents` and `DeviceProcessEvents`** for persistence and new accounts.
- **Check `AlertEvidence`** to see whether the attacker reached any other host.

> **Note on times:** the text below uses UTC. The screenshots display Eastern Time (UTC-4), so 11:42 PM in a screenshot is 03:42 UTC the next day.

---

## Steps Taken

### 1. Searched `DeviceLogonEvents` for Failed Logons

The "login prompts all night" were real. At `2026-04-22 03:42 UTC`, the external IP `20.110.92.50` tried **11 different accounts** (administrator, admin, sysadmin, helpdesk, m.smith, backup and others), about 10 attempts each, all within the same second. Trying many accounts with a few common passwords is a **password spray**, not a brute force against one account.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceLogonEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where ActionType == "LogonFailed"
| where isnotempty(RemoteIP)
| summarize Attempts = count(), FirstAttempt = min(Timestamp) by RemoteIP, AccountName
| order by FirstAttempt asc
```

![Password spray](Password%20spray.png)

---

### 2. Searched `DeviceLogonEvents` for Successful Logons

The spray worked on two accounts. `m.smith` (Mark's own account) logged in successfully from `20.110.92.50` at `03:42 UTC`, but the attacker never used it. Five minutes later, at `03:47 UTC`, the **`helpdesk`** account logged in from the same IP, and that is the account the attacker operated under for the rest of the intrusion.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceLogonEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where ActionType == "LogonSuccess"
| where isnotempty(RemoteIP) and not(ipv4_is_private(RemoteIP))
| project Timestamp, AccountName, LogonType, RemoteIP
| order by Timestamp asc
```

![Successful helpdesk logon](02-helpdesk-logon.png..png)

---

### 3. Searched `DeviceProcessEvents` for Commands Run as `helpdesk`

At `04:18 UTC`, the `helpdesk` account ran:

`cmd.exe /Q /c start "" "C:\Windows\Temp\WindowsUpdate.exe"`

The quiet `/Q /c` pattern launching a binary out of a Temp folder is the classic fingerprint of **Impacket wmiexec**, a remote execution tool. Right after that, `WindowsUpdate.exe` itself started running.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where AccountName == "helpdesk"
| project Timestamp, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp asc
```

![Processes run as helpdesk](3-helpdesk-processes.png)

---

### 4. Traced the Process Tree

The `cmd.exe` that launched the implant was spawned by **`wmiprvse.exe`** (the WMI provider host), which itself came from `svchost.exe`. That chain confirms the command was run **remotely over WMI**, not by a user sitting at the keyboard. The results also showed the implant later starting PowerShell and cmd five more times between `04:38` and `04:44 UTC`, which is when the attacker set up persistence (Steps 7 to 10).

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where FileName =~ "cmd.exe" and ProcessCommandLine has "WindowsUpdate.exe"
| project Timestamp, InitiatingProcessParentFileName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

![Process tree](04-process-tree.png)

---

### 5. Searched `DeviceNetworkEvents` for C2 Traffic

After filtering out normal Microsoft traffic on port 443, one domain stood out: **`updates.abordasync.website`**. At `04:18 UTC`, `WindowsUpdate.exe` connected to it. The domain resolves to `20.110.92.50`, the **same IP** the attacker logged in from, which ties the login and the implant to one piece of attacker infrastructure.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceNetworkEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where RemotePort == 443 and isnotempty(RemoteUrl)
| where not(RemoteUrl has_any ("microsoft.com", "windows.com", "azure.com", "windowsupdate.com", "msftconnecttest.com"))
| project Timestamp, InitiatingProcessFileName, RemoteIP, RemoteUrl
| order by Timestamp asc
```

![C2 domain](05-c2-domain.png)

---

### 6. Searched `DeviceFileEvents` for the Dropped Implant

At `04:17 UTC`, `WindowsUpdate.exe` was created in `C:\Windows\Temp\` with SHA256:

`20cef6a013953890f9d38605d25d60dd63b42b09946bbb18ddb4a456da306e77`

The creating process was **`ntoskrnl.exe`** (the Windows kernel), not a browser or a user. That means the file was written **over the network through an SMB admin share**, which is how wmiexec style tools deliver their payload. The other results (`DismHost.exe`) are normal Defender sensor activity.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceFileEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where FileName endswith ".exe"
| where FolderPath has_any ("\\Temp\\", "\\AppData\\", "\\Downloads\\", "\\Public\\")
| project Timestamp, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName
| order by Timestamp asc
```

![Dropped implant and hash](06-implant-hash.png)

---

### 7. Searched `DeviceRegistryEvents` for Run Key Persistence

At `04:38 UTC`, `reg.exe` created a Run key value named **`WindowsHealthCheck`** under `HKEY_CURRENT_USER\...\CurrentVersion\Run`, pointing to the implant in `C:\Windows\Temp\`. The name is disguised to look like a legitimate Windows health task. The implant now starts every time that user logs in.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceRegistryEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where RegistryKey has @"CurrentVersion\Run"
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

![Run key persistence](07-run-key.png..png)

---

### 8. Searched for Scheduled Task Persistence

At `04:43 UTC`, the attacker created a scheduled task named **`GoogleUpdaterTask`** that runs the implant. The name impersonates the real Google updater to blend in.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| where ProcessCommandLine has "WindowsUpdate"
| extend TaskName = extract(@"/tn\s+""?([^""\s]+)", 1, ProcessCommandLine)
| project Timestamp, TaskName, ProcessCommandLine
```

![Scheduled task](08-scheduled-task.png..png)

---

### 9. Searched for Service Persistence

At `04:44 UTC`, the attacker installed a Windows service named **`WindowsHealthSvc`** with `sc.exe create`, pointing to the implant. This is the third persistence mechanism, and the one most often missed during cleanup.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where FileName =~ "sc.exe" and ProcessCommandLine has "create"
| extend ServiceName = extract(@"create\s+""?([^""\s]+)", 1, ProcessCommandLine)
| project Timestamp, AccountName, ServiceName, ProcessCommandLine
```

![Malicious service](09-service.png..png)

---

### 10. Searched for a Backdoor Account

At `04:45 UTC`, the attacker created a local account named **`nexus_admin`**, and one minute later at `04:46 UTC` added it to the **Administrators** group. This gives them a way back in even if the `helpdesk` password is reset.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
let HostInQuestion = "npt-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where FileName in~ ("net.exe", "net1.exe")
| where ProcessCommandLine has "nexus_admin"
| extend Action = iff(ProcessCommandLine has "localgroup", "Added to Administrators", "Account created")
| project Timestamp, FileName, Action, ProcessCommandLine
| order by Timestamp asc
```

![Backdoor account](10-backdoor-account.png)

---

### 11. Searched `AlertEvidence` for Other Affected Hosts

The attacker did not stay on one machine. Besides `npt-ws01`, the server **`npt-srv01`** raised 10 alerts in the same window, including Azure RunScript use and a Defender tamper alert. That makes `npt-srv01` the second host, and containment has to cover it too.

**Query used to locate events:**

```kql
let start_time = datetime(2026-04-21T00:00:00.00Z);
let end_time = datetime(2026-04-23T00:00:00.00Z);
AlertEvidence
| where Timestamp between (start_time .. end_time)
| where DeviceName startswith "npt-"
| summarize Alerts = dcount(AlertId), AlertTitles = make_set(Title) by DeviceName
```

![Second host](11-second-host.png)

---

## Chronological Event Timeline

### 1. Password Spray
- **Timestamp:** `2026-04-22 03:42 UTC`
- **Event:** `20.110.92.50` tried 11 accounts on `npt-ws01`, about 10 attempts each.
- **Action:** Failed logons, then successful logon as `m.smith`.

### 2. Attacker Logs In as `helpdesk`
- **Timestamp:** `2026-04-22 03:47 UTC`
- **Event:** Successful network logon as `helpdesk` from `20.110.92.50`.
- **Action:** Initial access.

### 3. Implant Dropped
- **Timestamp:** `2026-04-22 04:17 UTC`
- **Event:** `WindowsUpdate.exe` written to `C:\Windows\Temp\` over SMB (created by `ntoskrnl.exe`).
- **SHA256:** `20cef6a013953890f9d38605d25d60dd63b42b09946bbb18ddb4a456da306e77`

### 4. Remote Execution
- **Timestamp:** `2026-04-22 04:18 UTC`
- **Event:** `wmiprvse.exe` spawned `cmd.exe /Q /c start "" "C:\Windows\Temp\WindowsUpdate.exe"` (Impacket wmiexec).
- **Action:** Implant running.

### 5. C2 Connection
- **Timestamp:** `2026-04-22 04:18 UTC`
- **Event:** `WindowsUpdate.exe` connected to `updates.abordasync.website` (`20.110.92.50`) on port 443.
- **Action:** Command and control established.

### 6. Persistence Set Up (three ways)
- **`04:38 UTC`:** Run key `WindowsHealthCheck` created.
- **`04:43 UTC`:** Scheduled task `GoogleUpdaterTask` created.
- **`04:44 UTC`:** Service `WindowsHealthSvc` created.

### 7. Backdoor Account
- **Timestamp:** `2026-04-22 04:45 to 04:46 UTC`
- **Event:** `nexus_admin` created and added to Administrators.

### 8. Lateral Movement
- **Event:** `npt-srv01` raised alerts in the same window, including Azure RunScript use and Defender tampering.

---

## Summary

This was a real intrusion, not a false alarm. An attacker password sprayed `npt-ws01` from `20.110.92.50`, got in with the `helpdesk` account, dropped an implant over SMB and ran it remotely with Impacket wmiexec. The implant called back to `updates.abordasync.website`, which resolves to the same attacker IP. The attacker then set up **three separate persistence mechanisms** (Run key, scheduled task and service), created a backdoor admin account `nexus_admin`, and moved on to the server `npt-srv01`.

---

## Response Taken

My containment plan:
- **Isolate** `npt-ws01` and `npt-srv01` in Defender for Endpoint.
- **Disable** the `helpdesk` and `nexus_admin` accounts, and force a password reset on `m.smith`.
- **Block** `20.110.92.50` and `updates.abordasync.website` at the firewall, DNS and proxy.
- **Add the implant hash** to Defender custom indicators so it is blocked across all devices.
- **Remove all three persistence mechanisms:** the `WindowsHealthCheck` Run key, the `GoogleUpdaterTask` scheduled task, and the `WindowsHealthSvc` service, then delete `C:\Windows\Temp\WindowsUpdate.exe`.

---

## MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | T1110.003 Password Spraying | 11 accounts tried from `20.110.92.50` |
| Initial Access | T1078 Valid Accounts | `helpdesk` logon |
| Execution | T1047 Windows Management Instrumentation | `wmiprvse.exe` spawning `cmd.exe` |
| Lateral Movement | T1570 Lateral Tool Transfer | Implant written over SMB by `ntoskrnl.exe` |
| Persistence | T1547.001 Registry Run Keys | `WindowsHealthCheck` |
| Persistence | T1053.005 Scheduled Task | `GoogleUpdaterTask` |
| Persistence | T1543.003 Windows Service | `WindowsHealthSvc` |
| Persistence | T1136.001 Local Account | `nexus_admin` |
| Privilege Escalation | T1098 Account Manipulation | `nexus_admin` added to Administrators |
| Defense Evasion | T1036 Masquerading | Names imitating Windows and Google |
| Command and Control | T1071.001 Web Protocols | HTTPS to `updates.abordasync.website` |
| Lateral Movement | T1021 Remote Services | Activity on `npt-srv01` |
