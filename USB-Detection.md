# USB/Removable Media Detection (T1091)

## Overview

Infected USB drives propagate malware without requiring network access or user interaction beyond plugging in the device.

## Detection

### Drive Letter Indicator

```powershell
# Find processes executing from external drives (D-Z:)
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" |
  Where-Object {$_.Properties[20].Value -match '^[D-Z]:\\'} |
  Select-Object TimeCreated, @{n='Process';e={$_.Properties[20].Value}}
```

### Common Malicious Files

- `RECOVERY.lnk` (shortcut to malware)
- `Photos.exe` (folder icon)  
- `photo_2024_01.jpg.exe` (double-extension)

## Red Flags

✅ Process image from drive letter (E:, F:, G:)  
✅ Suspicious executable names  
✅ Unusual parent process  
✅ Multiple files from same drive  

