# SIEM Detection Queries - Splunk & ELK

## Splunk Queries

### RDP Brute Force
```spl
source="WinEventLog:Security" EventCode=4625 Logon_Type=10
| stats count by src_ip, user
| where count > 50
| rename src_ip as "Source IP", user as "Account", count as "Failed Attempts"
```

### Successful RDP After Brute Force
```spl
source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) Logon_Type=10
| stats count as attempts by src_ip, EventCode
| where attempts > 1
```

### New User Accounts
```spl
source="WinEventLog:Security" EventCode=4720
| table TimeCreated, TargetUserName, SubjectUserName
| where TargetUserName like "%admin%" OR TargetUserName like "%backup%"
```

### Users Added to Admin Group
```spl
source="WinEventLog:Security" EventCode=4732 TargetUserName="Administrators"
| stats values(MemberName) as Added_User by TimeCreated
```

### Malicious Service Installation
```spl
source="WinEventLog:Security" EventCode=4697
| where ServiceFileName like "%temp%" OR ServiceFileName like "%appdata%"
| table TimeCreated, ServiceName, ServiceFileName
```

### Scheduled Task Creation
```spl
source="WinEventLog:Security" EventCode=4698
| where TaskName not like "%Microsoft%"
| stats count by TaskName
| where count > 0
```

### Process Execution from USB
```spl
source="sysmon" EventID=1 (Image like "D:\\*" OR Image like "E:\\*" OR Image like "F:\\*")
| table TimeCreated, Image, ParentImage, CommandLine
```

### Discovery Commands Execution
```spl
source="sysmon" EventID=1 (CommandLine like "%whoami%" OR CommandLine like "%systeminfo%" OR CommandLine like "%ipconfig%")
| stats count by ComputerName, CommandLine
```

### Mimikatz Execution
```spl
source="sysmon" EventID=1 (CommandLine like "%mimikatz%" OR CommandLine like "%sekurlsa%")
| table TimeCreated, CommandLine, ParentImage
```

---

## ELK (Elasticsearch) Queries

### RDP Brute Force (KQL)
```
event.code: 4625 AND winlog.logon_type: 10 AND process.name: *RDP*
```

### Failed + Successful Logon Pattern
```
(event.code: 4625 OR event.code: 4624) AND winlog.logon_type: 10
```

### New Administrative Users
```
event.code: 4720 AND (user.name: *admin* OR user.name: *backup*)
```

### Suspicious Service Installation
```
event.code: 4697 AND (file.path: *Temp* OR file.path: *AppData* OR file.path: *ProgramData*)
```

---

