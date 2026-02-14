# Persistence via Backdoor User Accounts (T1136)

## Event ID 4720 - User Account Created

```powershell
# Find new accounts
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4720]]" |
  Select-Object TimeCreated, @{n='NewAccount';e={$_.Properties[0].Value}}, @{n='Creator';e={$_.Properties[6].Value}}
```

## Event ID 4732 - User Added to Admin

```powershell
# Find users added to Administrators
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4732]]" |
  Where-Object {$_.Properties[2].Value -like "*Administrators*"} |
  Select-Object TimeCreated, @{n='User';e={$_.Properties[1].Value}}
```

## Detection Pattern

```
4720 (Create) → 4732 (Add to Admin) = Backdoor Setup
(Usually within 1-2 minutes)
```

## Red Flags

✅ Account created by SYSTEM  
✅ Created at 3 AM  
✅ Suspicious names (svc-admin, mr.backup)  
✅ Immediately added to Administrators  

