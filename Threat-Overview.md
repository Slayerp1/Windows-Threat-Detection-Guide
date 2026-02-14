# Windows Threat Landscape Overview

## Attack Lifecycle

```
1. INITIAL ACCESS
   ├─ RDP Brute Force (T1133)
   ├─ Phishing (T1566)
   └─ USB (T1091)

2. DISCOVERY & ENUMERATION
   ├─ whoami, systeminfo
   ├─ net user, tasklist
   └─ Antivirus detection

3. PERSISTENCE
   ├─ Backdoor Accounts (T1136)
   ├─ Services (T1543)
   ├─ Scheduled Tasks (T1053)
   └─ Run Keys

4. CREDENTIAL ACCESS
   ├─ Mimikatz
   ├─ Browser credentials
   └─ SSH keys

5. EXFILTRATION
   ├─ Cloud services
   ├─ Direct upload
   └─ DNS tunneling

6. IMPACT
   ├─ Ransomware
   ├─ Data destruction
   └─ Lateral movement
```

## Key Statistics

- 5M+ exposed RDP systems on internet
- 41x increase in phishing since ChatGPT (2022-2024)
- Scheduled tasks = #1 persistence method
- Average breach time to detection: 200+ days

## MITRE ATT&CK Techniques Covered

- T1133 - External Remote Services
- T1566 - Phishing
- T1091 - Removable Media
- T1136 - Create Account
- T1543 - Service Installation
- T1053 - Scheduled Task

