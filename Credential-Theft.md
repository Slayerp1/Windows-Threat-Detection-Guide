# Credential Theft & Exfiltration

## Credential Access Indicators

### Mimikatz Execution

```powershell
# Find credential dumper execution
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" |
  Where-Object {$_.Properties[20].Value -match 'mimikatz|sekurlsa|lsadump'} |
  Select-Object TimeCreated, @{n='CommandLine';e={$_.Properties[20].Value}}
```

### Browser Credential Access

```powershell
# Find access to browser credential storage
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=11]]" |
  Where-Object {$_.Properties[10].Value -match 'Chrome|Firefox|Edge'}
```

## Data Exfiltration Indicators

### Archive Creation

```cmd
7z a archive.zip folder\
Compress-Archive -Path C:\Temp -DestinationPath C:\Temp.zip
```

### Cloud Upload

- DropBox  
- Mega  
- OneDrive  
- Google Drive  

### Network Exfiltration

```powershell
# Find suspicious outbound connections
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=3]]" |
  Where-Object {$_.Properties[18].Value -notmatch '192.168|10.0|172.16|127.0'}
```

## Red Flags

✅ Credential dumper execution  
✅ Browser credential access  
✅ Archive creation  
✅ Upload to suspicious domain  
✅ Large data transfer  

