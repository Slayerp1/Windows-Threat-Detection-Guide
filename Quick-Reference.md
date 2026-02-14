# Quick Reference - Event IDs & Commands

## Event IDs Cheat Sheet

### Authentication (T1133 - RDP Brute Force)

| Event ID | Event Name | What To Look For | Action |
|----------|-----------|-----------------|--------|
| 4625 | Failed Logon | >50 from external IP in 5 min | ALERT - Brute force |
| 4624 | Successful Logon | After 4625, off-hours, admin | CONFIRM - Breach |

**Check These Fields:**
- `Logon Type: 10` = RDP
- `Source Network Address` = External IP?
- `Account Name` = Admin account?
- `TimeCreated` = Off-hours (3 AM)?

---

### User Management (T1136 - Backdoor Accounts)

| Event ID | Event Name | What To Look For | Action |
|----------|-----------|-----------------|--------|
| 4720 | User Created | SYSTEM creator, 3 AM, odd names | INVESTIGATE |
| 4724 | Password Reset | Admin account, unusual time | INVESTIGATE |
| 4732 | User Added to Group | After 4720, added to Admins | ESCALATE |

**Pattern Detection:**
```
4720 (Create) → 4732 (Add to Admin) = Backdoor Setup
Usually within 1-2 minutes
```

---

### Service & Task Management (T1543, T1053)

| Event ID | Event Name | What To Look For | Action |
|----------|-----------|-----------------|--------|
| 4697 | Service Installed | Temp/AppData path, System account | INVESTIGATE |
| 4698 | Task Created | Startup trigger, hidden, System | **CRITICAL** |
| 7045 | Service Installed (System Log) | Same as 4697 | INVESTIGATE |

**Red Flags:**
- Path: `C:\Temp\`, `%APPDATA%`, `%PROGRAMDATA%`
- Trigger: `AtStartup`, `AtLogon`
- Account: `SYSTEM` (elevated)
- Hidden: `Yes`

---

### Sysmon Event IDs

| Event ID | Event Name | Purpose | Example |
|----------|-----------|---------|---------|
| 1 | Process Creation | Track process execution | `cmd.exe` launched by `invoice.pdf.exe` |
| 11 | File Creation | Track file creation | `invoice.zip` in Downloads |
| 13 | Registry Modification | Track registry changes | New Run key entry |
| 3 | Network Connection | Track network activity | Process connects to C2 server |

---

## PowerShell Quick Commands

### RDP Brute Force Detection
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625]]" | Group-Object -Property {$_.Properties[5].Value} | Where {$_.Count -gt 50}
```

### Check Recent Logons
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624]]" | Select TimeCreated -First 10
```

### Find New Accounts
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4720]]"
```

### Find Scheduled Tasks
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4698]]"
```

### Find Services Created
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4697]]"
```

---

## CMD Quick Commands

### User Discovery
```cmd
whoami                          # Current user
net user                        # List users
net localgroup Administrators   # List admins
```

### System Discovery
```cmd
systeminfo                      # OS details
tasklist /v                     # Running processes
ipconfig /all                   # Network info
```

### Antivirus Check
```powershell
Get-WmiObject -Namespace "root\SecurityCenter2" -Query "SELECT * FROM AntivirusProduct"
```

---

## Sysmon Log Location

```
C:\Windows\System32\winevt\Logs\Sysmon%4Operational.evtx
```

## Enable Sysmon (Admin)

```powershell
.\Sysmon.exe -i -m
```

---

## Event Viewer Navigation

```
eventvwr.msc
→ Windows Logs
  → Security (4625, 4624, 4720, 4732, 4697, 4698)
  → System (7045)
→ Applications and Services Logs
  → Sysmon/Operational (1, 11, 13)
```

---

## Splunk Quick Queries

### RDP Brute Force
```spl
source="WinEventLog:Security" EventCode=4625 Logon_Type=10
| stats count by src_ip
| where count > 50
```

### New Accounts
```spl
source="WinEventLog:Security" EventCode=4720 OR EventCode=4732
| table TimeCreated, TargetUserName
```

### Malicious Services
```spl
source="WinEventLog:Security" EventCode=4697
| search ServiceFileName="*temp*" OR ServiceFileName="*appdata*"
```

---

## Critical Red Flags

🚨 **IMMEDIATE ALERT:**
- Event 4625: 50+ failures in 5 minutes from external IP
- Event 4624: Successful logon after 4625 failures
- Event 4720 → 4732: Account created then made admin
- Event 4698: Task with startup trigger + system account

---

## Response Quick Checklist

```
☐ Confirm breach (4624 after 4625?)
☐ Isolate system (disconnect network)
☐ Preserve evidence (save event logs)
☐ Check for persistence (4720, 4697, 4698)
☐ Contain (reset passwords, block IP)
☐ Hunt (check other systems)
```

---

See [RDP-Detection.md](/RDP-Detection.md) for full details!
