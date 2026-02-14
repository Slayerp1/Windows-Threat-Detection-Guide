# Persistence via Service Installation (T1543)

## Event ID 4697 - Service Installed

```powershell
# Find service installations
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4697]]" |
  Select-Object TimeCreated, @{n='ServiceName';e={$_.Properties[1].Value}}, @{n='FilePath';e={$_.Properties[2].Value}}
```

## Suspicious Indicators

```powershell
# Find services in suspicious paths
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4697]]" |
  Where-Object {$_.Properties[2].Value -match 'Temp|AppData|ProgramData'}
```

## Red Flags

✅ File path: C:\Temp\, %APPDATA%, %PROGRAMDATA%  
✅ Start type: Automatic  
✅ Account: SYSTEM  
✅ Name mimics legitimate (WinUpdate, WinDefend)  

