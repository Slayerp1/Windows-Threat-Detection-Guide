# Windows Event Log Fundamentals

## Event Log Types

### Security Log
- Authentication (4624, 4625)
- Account management (4720, 4732)
- Service/task creation (4697, 4698)
- Group policy changes

### System Log
- Service installation (7045)
- System events
- Driver loading

### Application Log
- Application-specific events

### Sysmon Log
- Process creation (Event ID 1)
- File creation (Event ID 11)
- Registry modification (Event ID 13)
- Network connection (Event ID 3)

## Event Structure

```
Event ID: Unique identifier for event type
Timestamp: When event occurred
Source: Which system generated event
Level: Severity (Information, Warning, Error, Critical)
Event Data: Specific details (account name, IP, etc.)
```

## Opening Event Viewer

```
Method 1: GUI
eventvwr.msc

Method 2: Command Line
Get-WinEvent -LogName Security

Method 3: PowerShell Script
See PowerShell-Scripts.md
```

## Log Locations

```
C:\Windows\System32\winevt\Logs\Security.evtx
C:\Windows\System32\winevt\Logs\System.evtx
C:\Windows\System32\winevt\Logs\Sysmon%4Operational.evtx
```

