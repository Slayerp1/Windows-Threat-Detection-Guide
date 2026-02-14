# RDP Brute Force & Breach Detection (T1133)

## Overview

Remote Desktop Protocol (RDP) brute force is one of the most common initial access methods. Attackers scan for exposed RDP ports (3389) and use automated tools to guess credentials.

**Statistics:**
- 5,000,000+ RDP-enabled machines exposed on internet
- Called "Ransomware Deployment Protocol" by defenders
- Average compromise time: 2-3 days with weak credentials

---

## Attack Flow

```
┌─────────────────────────────────────────────┐
│ 1. Network Scan                             │
│    Botnet discovers open RDP port (3389)    │
└─────────────────────┬───────────────────────┘
                      │
┌─────────────────────▼───────────────────────┐
│ 2. Brute Force Attempt                      │
│    Multiple login attempts (Event 4625)     │
│    Common usernames: Administrator, admin   │
└─────────────────────┬───────────────────────┘
                      │
┌─────────────────────▼───────────────────────┐
│ 3. Successful Logon (Event 4624)            │
│    Credentials guessed after ~100 attempts  │
└─────────────────────┬───────────────────────┘
                      │
┌─────────────────────▼───────────────────────┐
│ 4. Lateral Movement & Persistence           │
│    Attacker runs discovery, creates backdoor│
└─────────────────────────────────────────────┘
```

---

## Event ID 4625 - Failed Logon Detection

### What It Is

Event 4625 logs every failed logon attempt. RDP brute force generates hundreds/thousands of these events in short periods.

### Detection Method 1: Event Viewer (GUI)

1. Open Event Viewer: `eventvwr.msc`
2. Navigate to: Windows Logs → Security
3. Right-click → Filter Current Log
4. Enter Event ID: `4625`
5. Click OK and review
6. Look for: Same source IP, Logon Type 10, 50+ attempts

### Detection Method 2: PowerShell Query

```powershell
# Find RDP brute force (>50 failures from same source in 5 min)
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625 and (EventData[Data[@Name='LogonType']='10'])]]" |
  Group-Object -Property {$_.Properties[5].Value} |
  Where-Object {$_.Count -gt 50} |
  Select-Object @{n='SourceIP';e={$_.Name}}, Count |
  Format-Table -AutoSize
```

### Detection Method 3: Splunk Query

```spl
source="WinEventLog:Security" EventCode=4625 Logon_Type=10
| stats count by src_ip, user
| where count > 50
| table src_ip, user, count
```

### What To Look For

| Field | Value | Meaning |
|-------|-------|---------|
| Event ID | 4625 | Failed logon |
| Logon Type | 10 | RDP (RemoteInteractive) |
| Source Network Address | External IP | Not corporate network |
| Account Name | Administrator | Privileged account targeted |
| Count | 50+ in 5 min | Brute force indicator |

### Red Flags

✅ Failed logons from external IP  
✅ High failure count (100+) in short time  
✅ Attempts to administrative accounts  
✅ Repeated pattern from same source  
✅ Followed by successful logon (4624)  

---

## Event ID 4624 - Successful Logon Detection

### What It Is

Event 4624 logs successful logon. If it occurs after 4625 brute force, it indicates a compromised system.

### PowerShell Detection

```powershell
# Find successful RDP logons from external IPs in last 24 hours
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624 and (EventData[Data[@Name='LogonType']='10'])]]" |
  Where-Object {$_.TimeCreated -gt (Get-Date).AddHours(-24)} |
  Select-Object TimeCreated, @{n='Account';e={$_.Properties[5].Value}}, @{n='SourceIP';e={$_.Properties[18].Value}} |
  Sort-Object TimeCreated -Descending |
  Format-Table -AutoSize
```

### Red Flags

🚨 Logon at unusual time (3 AM, weekend)  
🚨 From external IP (not corporate network)  
🚨 To administrative account  
🚨 Preceded by 4625 failures  
🚨 Followed by discovery commands  

### This = CONFIRMED BREACH

---

## Full Attack Timeline

```
Time    Event ID    Activity                           Detection
──────  ──────────  ─────────────────────────────────  ────────────────
16:45   4625        Brute force starts                 Filter 4625
        ×1000       Failed attempts from 203.0.113.45  Count > 50 = ALERT
        
17:12   4624        Successful login                   Check 4624 after 4625
        Admin       Administrator account breached     Confirm IP match
        
17:15   4720        Backdoor account created          Event 4720
        svc-backup  Creation at 3 PM (unusual)        Verify with admin
        
17:16   4732        Account made admin                Event 4732
        svc-backup  Added to Administrators           2-minute pattern
        
17:18   Sysmon 1    Discovery commands executed       Parent: RDP session
        whoami      ipconfig, systeminfo, net user    Process tree analysis
        
17:45   Sysmon 3    C2 connection established         Network anomaly
        PowerShell  Connects to external server       Block IP at firewall
```

---

## Incident Response

### Step 1: Confirm (5 min)
```powershell
# Verify breach
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624 and EventData[Data[@Name='LogonType']='10']]]" | 
  Select-Object TimeCreated, @{n='Account';e={$_.Properties[5].Value}}, @{n='SourceIP';e={$_.Properties[18].Value}} |
  Where-Object {$_.SourceIP -eq "SUSPICIOUS_IP"} |
  Format-Table -AutoSize
```

### Step 2: Isolate (5 min)
- Disconnect network cable immediately
- Do NOT shut down (preserve memory/evidence)

### Step 3: Preserve Evidence (10 min)
```powershell
# Save Security Event Log
wevtutil epl Security C:\Evidence\Security.evtx
```

### Step 4: Check For Persistence (20 min)
```powershell
# Check for backdoor accounts created around breach time
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4720 or EventID=4732]]" |
  Where-Object {$_.TimeCreated -gt (Get-Date "2025-02-14 17:00") -and $_.TimeCreated -lt (Get-Date "2025-02-14 18:00")}
```

### Step 5: Contain (30 min)
1. Reset ALL user passwords
2. Disable compromised account
3. Remove backdoor accounts
4. Delete malicious services/tasks (see Persistence files)
5. Block source IP at firewall

---

## Prevention

✅ Disable RDP if not needed  
✅ Use VPN for remote access instead  
✅ Change default port (3389 → random)  
✅ Enforce strong passwords  
✅ Enable MFA/2FA  
✅ Monitor Event ID 4625  
✅ Set alert threshold (50+ failures = immediate alert)  
✅ Enable account lockout policy  

---

## MITRE ATT&CK

- **Technique:** T1133 - External Remote Services
- **Tactic:** Initial Access
- **Platforms:** Windows
- **Detection:** Event IDs 4625, 4624

---

See [Incident-Response.md](/Incident-Response.md) for full response procedures!
