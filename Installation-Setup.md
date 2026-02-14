# Installation & Lab Setup

## Prerequisites

### Windows System
- Windows Server 2016+ or Windows 10+
- Administrator access
- Network connectivity

### Enable Event Logging

```powershell
# Enable RDP-related auditing
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable

# Enable other critical events
auditpol /set /category:"Account Management" /success:enable /failure:enable
auditpol /set /category:"Process Creation" /success:enable
```

### Install Sysmon (Optional but Recommended)

```powershell
# Download Sysmon
# From: https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon

# Install with monitoring
.\Sysmon.exe -i -m

# Verify installation
Get-Service Sysmon
```

## Lab Environment

### Minimal Lab (1 System)
1. Windows Server VM
2. Enable Event Logging
3. Generate test traffic
4. Analyze logs

### Complete Lab (3+ Systems)
1. Domain Controller
2. Windows Server
3. Windows Workstation
4. SIEM (Splunk/ELK)

## Test Data

### Generate RDP Traffic
```cmd
# Test RDP connectivity
mstsc /v:target-ip
```

### Generate Discovery Commands
```powershell
whoami
systeminfo
ipconfig /all
net user
tasklist /v
```

