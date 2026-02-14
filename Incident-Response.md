# Incident Response Procedures

## RDP Breach Response Checklist

### Step 1: Confirm Breach (5 minutes)

```powershell
# Verify Event 4624 after 4625 from external IP
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624 and (EventData[Data[@Name='LogonType']='10'])]]" |
  Where-Object {$_.TimeCreated -gt (Get-Date).AddHours(-1)} |
  Select-Object TimeCreated, @{n='Account';e={$_.Properties[5].Value}}, @{n='SourceIP';e={$_.Properties[18].Value}}
```

**Document:**
- ☐ Timestamp of successful logon
- ☐ Source IP address
- ☐ Account name used
- ☐ Computer name

### Step 2: Isolate System (5 minutes)

- ☐ Disconnect network cable (do NOT reboot)
- ☐ Unplug from network completely
- ☐ Preserve memory for forensics

### Step 3: Preserve Evidence (10 minutes)

```powershell
# Save Security Event Log
wevtutil epl Security C:\Evidence\Security.evtx

# Export to CSV
Get-WinEvent -LogName Security | Export-Csv -Path C:\Evidence\Security.csv -NoTypeInformation

# Save Sysmon logs
wevtutil epl "Sysmon/Operational" C:\Evidence\Sysmon.evtx
```

### Step 4: Determine Scope (20 minutes)

```powershell
# Check for backdoor accounts
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4720]]" |
  Where-Object {$_.TimeCreated -gt (Get-Date).AddDays(-1)} |
  Select-Object TimeCreated, @{n='NewAccount';e={$_.Properties[0].Value}}

# Check for malicious services
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4697]]"

# Check for scheduled tasks
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4698]]"
```

**Document:**
- ☐ Backdoor accounts found
- ☐ Services created
- ☐ Tasks created
- ☐ Files accessed

### Step 5: Contain Breach (30 minutes)

```cmd
REM Reset ALL user passwords
net user administrator NewSecurePassword123!
net user [otheruser] NewSecurePassword456!

REM Disable compromised account
net user [compromised_account] /active:no

REM Remove backdoor accounts
net user [backdoor_account] /delete

REM Delete malicious services
sc delete BadService

REM Delete malicious tasks
schtasks /delete /tn "MaliciousTask" /f
```

**At Firewall:**
- ☐ Block source IP address
- ☐ Revoke VPN credentials
- ☐ Disable user accounts

### Step 6: Hunt (Ongoing)

```powershell
# Check other systems for similar patterns
# Look for same source IP accessing other servers
# Check for lateral movement attempts
# Analyze all RDP logon events from that time period
```

---

## Backdoor Account Response

**When Found:**
```cmd
☐ Disable account: net user [account] /active:no
☐ Reset password: net user [account] NewPassword
☐ Remove from groups: net localgroup Administrators [account] /delete
☐ Delete account: net user [account] /delete
```

---

## Malicious Service Response

**When Found:**
```cmd
☐ Stop service: net stop [ServiceName]
☐ Delete service: sc delete [ServiceName]
☐ Quarantine executable: move C:\malware.exe C:\Quarantine\
☐ Check logs for when it ran
```

---

## Malicious Task Response

**When Found:**
```cmd
☐ Delete task: schtasks /delete /tn "TaskName" /f
☐ Quarantine executable: move C:\malware.exe C:\Quarantine\
☐ Check logs for execution history
```

---

## Timeline Analysis Template

```
Timestamp    EventID    Action                      Evidence
──────────   ───────    ─────────────────────────   ──────────
16:45        4625       Brute force starts          (Event log)
17:12        4624       Breach confirmed            (Event log)
17:15        4720       Backdoor created            (Event log)
17:16        4732       Made admin                  (Event log)
17:18        Sysmon 1   Discovery commands          (Process tree)
17:45        Sysmon 3   C2 connection               (Network logs)
```

