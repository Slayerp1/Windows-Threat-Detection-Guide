# PowerShell Detection Scripts

## RDP Brute Force Detection

```powershell
# Find RDP brute force (>50 failures from same IP)
$events = Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625 and (EventData[Data[@Name='LogonType']='10'])]]"
$grouped = $events | Group-Object -Property {$_.Properties[5].Value}
$grouped | Where-Object {$_.Count -gt 50} | Select-Object Name, Count
```

## RDP Successful Logons

```powershell
# Find successful RDP logons in last 24 hours
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624 and (EventData[Data[@Name='LogonType']='10'])]]" |
  Where-Object {$_.TimeCreated -gt (Get-Date).AddHours(-24)} |
  Select-Object TimeCreated, @{n='Account';e={$_.Properties[5].Value}}, @{n='SourceIP';e={$_.Properties[18].Value}} |
  Sort-Object TimeCreated -Descending
```

## Phishing File Detection

```powershell
# Find suspicious files in Downloads (Sysmon)
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=11]]" |
  Where-Object {$_.Properties[10].Value -match "Downloads" -and $_.Properties[10].Value -match "\.exe"} |
  Select-Object TimeCreated, @{n='File';e={$_.Properties[10].Value}}, @{n='Image';e={$_.Properties[4].Value}}
```

## USB External Drive Execution

```powershell
# Find processes executing from external drives (D-Z:)
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" |
  Where-Object {$_.Properties[20].Value -match '^[D-Z]:\\'} |
  Select-Object TimeCreated, @{n='Process';e={$_.Properties[20].Value}}, @{n='ParentProcess';e={$_.Properties[11].Value}}
```

## Discovery Commands

```powershell
# Find discovery commands executed
$commands = @('whoami', 'systeminfo', 'ipconfig', 'net user', 'tasklist', 'Get-Service')
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" |
  Where-Object {
    $cmd = $_.Properties[20].Value
    $commands | ForEach-Object { if ($cmd -like "*$_*") { return $true } }
  } |
  Select-Object TimeCreated, @{n='CommandLine';e={$_.Properties[20].Value}}, @{n='ParentProcess';e={$_.Properties[11].Value}}
```

## New User Account Creation

```powershell
# Find new user accounts created
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4720]]" |
  Where-Object {$_.TimeCreated -gt (Get-Date).AddDays(-7)} |
  Select-Object TimeCreated, @{n='NewAccount';e={$_.Properties[0].Value}}, @{n='Creator';e={$_.Properties[6].Value}}
```

## Users Added to Admin Group

```powershell
# Find when users are added to administrative groups
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4732]]" |
  Select-Object TimeCreated, @{n='UserAdded';e={$_.Properties[1].Value}}, @{n='Group';e={$_.Properties[2].Value}} |
  Where-Object {$_.Group -like "*Administrators*"}
```

## Service Installation

```powershell
# Find service installations (especially suspicious ones)
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4697]]" |
  Select-Object TimeCreated, @{n='ServiceName';e={$_.Properties[1].Value}}, @{n='FilePath';e={$_.Properties[2].Value}} |
  Where-Object {$_.FilePath -match 'Temp|AppData|ProgramData'}
```

## Scheduled Task Creation

```powershell
# Find scheduled task creation events
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4698]]" |
  Select-Object TimeCreated, ID, Message |
  Where-Object {$_.TimeCreated -gt (Get-Date).AddDays(-1)}
```

## Mimikatz/Credential Dumper

```powershell
# Find credential dumping attempts
Get-WinEvent -LogName "Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" |
  Where-Object {$_.Properties[20].Value -match 'mimikatz|sekurlsa|lsadump|hashdump'} |
  Select-Object TimeCreated, @{n='CommandLine';e={$_.Properties[20].Value}}
```

## All Suspicious Events (24h)

```powershell
# Get summary of all suspicious events
$suspiciousIDs = @(4625, 4624, 4720, 4732, 4697, 4698)
Get-WinEvent -LogName Security |
  Where-Object {$suspiciousIDs -contains $_.ID -and $_.TimeCreated -gt (Get-Date).AddHours(-24)} |
  Group-Object -Property ID |
  Select-Object Name, Count |
  Sort-Object Name
```

## Export Event Log

```powershell
# Export security log to CSV for analysis
Get-WinEvent -LogName Security |
  Where-Object {$_.TimeCreated -gt (Get-Date).AddDays(-7)} |
  Select-Object TimeCreated, ID, Message |
  Export-Csv -Path "C:\Logs\Security.csv" -NoTypeInformation
```

