# Phishing Attachment Detection (T1566)

## Overview

Phishing is one of the most common initial access vectors. Attackers send malicious attachments that users execute, leading to system compromise.

## Attack Pattern

```
Email with attachment
     ↓
User opens attachment (ZIP/RAR)
     ↓
Extracts malicious file (invoice.pdf.exe)
     ↓
Double-extension trick (appears as PDF)
     ↓
User double-clicks executable
     ↓
Malware execution
```

## Sysmon Detection Chain

### Event 11 - File Creation

```powershell
# Find files in Downloads folder
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=11]]" |
  Where-Object {$_.Properties[10].Value -match "Downloads" -and $_.Properties[10].Value -match "\.exe|\.zip|\.rar"} |
  Select-Object TimeCreated, @{n='File';e={$_.Properties[10].Value}}
```

### Event 1 - Process Execution

```powershell
# Find executable execution from Downloads
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" |
  Where-Object {$_.Properties[20].Value -match "Downloads.*\.exe"} |
  Select-Object TimeCreated, @{n='CommandLine';e={$_.Properties[20].Value}}, @{n='Parent';e={$_.Properties[11].Value}}
```

## Red Flags

✅ File with double-extension: `invoice.pdf.exe`  
✅ Executable in Downloads folder  
✅ Parent process: explorer.exe  
✅ Child processes: cmd.exe, powershell.exe  
✅ Unusual file icon  

