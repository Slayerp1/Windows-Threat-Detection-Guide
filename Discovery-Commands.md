# Discovery & Enumeration Detection

## Overview

After gaining access, attackers run discovery commands to understand the environment (users, groups, services, network, antivirus).

## Common Discovery Commands

### User Discovery
```cmd
whoami          # Current user
net user        # List users
net localgroup  # List groups
query user      # Logged-in users
```

### System Discovery
```cmd
systeminfo      # OS details
tasklist /v     # Processes
wmic product    # Installed software
Get-Service     # Services
```

### Network Discovery
```cmd
ipconfig /all   # Network config
netstat -ano    # Connections
arp -a          # ARP cache
route print     # Routing table
```

### Antivirus Detection
```powershell
Get-WmiObject -Namespace "root\SecurityCenter2" -Query "SELECT * FROM AntivirusProduct"
Get-MpPreference
Get-Service WinDefend
```

## Detection

```powershell
# Find discovery commands executed
$commands = @('whoami', 'systeminfo', 'ipconfig', 'net user', 'tasklist')
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" |
  Where-Object {
    $cmd = $_.Properties[20].Value
    $commands | ForEach-Object { if ($cmd -like "*$_*") { return $true } }
  } |
  Select-Object TimeCreated, @{n='CommandLine';e={$_.Properties[20].Value}}
```

## Red Flags

✅ Multiple discovery commands in short timeframe  
✅ Parent process: malware or cmd.exe  
✅ Immediately after breach  
✅ Followed by lateral movement  

