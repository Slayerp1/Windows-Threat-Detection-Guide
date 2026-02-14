# Troubleshooting Common Issues

## Event Log Not Showing Events

**Problem:** Can't find Event ID 4625 in Security log

**Solution:**
```powershell
# Check if auditing is enabled
auditpol /get /category:*

# Enable RDP-related auditing
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
```

---

## PowerShell Script Returns No Results

**Problem:** PowerShell query returns empty

**Solution:**
```powershell
# Check if event log has data
Get-WinEvent -ListLog Security

# Try simpler query
Get-WinEvent -LogName Security | Select-Object -First 10

# Check event log size
Get-WinEvent -LogName Security | Measure-Object
```

---

## Sysmon Not Working

**Problem:** Sysmon/Operational log is empty

**Solution:**
```powershell
# Check Sysmon status
Get-Service Sysmon | Select-Object Status

# Reinstall Sysmon
.\Sysmon.exe -u
.\Sysmon.exe -i -m -r

# Check permissions
whoami /priv
```

---

## High False Positives

**Problem:** Too many alerts, hard to find real threats

**Solution:**
- Whitelist legitimate administrative activities
- Set higher thresholds (100+ instead of 50)
- Exclude specific accounts/IPs
- Combine multiple indicators (4625 + 4624)

---

## Performance Issues

**Problem:** Event log queries are slow

**Solution:**
```powershell
# Filter by date first
Get-WinEvent -LogName Security -FilterXPath "*[System[TimeCreated[@SystemTime>='2025-02-14T00:00:00.000Z']]]"

# Use Where-Object more efficiently
Get-WinEvent -LogName Security -MaxEvents 10000 | Where-Object {$_.ID -eq 4625}
```

