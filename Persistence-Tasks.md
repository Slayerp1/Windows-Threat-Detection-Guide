# Persistence via Scheduled Tasks (T1053) - MOST COMMON

## Event ID 4698 - Scheduled Task Created

```powershell
# Find scheduled task creation
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4698]]" |
  Select-Object TimeCreated, Message
```

## Why Critical

- #1 persistence method used by attackers
- Easy to create, hard to detect
- Runs with elevated privileges
- Survives reboots

## Red Flags

✅ Task runs at startup (AtStartup trigger)  
✅ Task runs as SYSTEM  
✅ Task path NOT under \Microsoft\Windows\  
✅ Task content: powershell, cmd, certutil  
✅ Task runs hidden  
✅ Created at unusual time (3 AM)  

## Command Example

```cmd
schtasks /create /tn "BadTask" /tr "C:\malware.exe" /sc onstart /ru System
```

