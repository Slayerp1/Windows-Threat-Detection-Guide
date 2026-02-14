# Windows Threat Detection Guide

> **Comprehensive guide to Windows threat detection - from Initial Access to Persistence**

A practical, hands-on resource for SOC analysts, incident responders, and defenders to understand, detect, and respond to Windows-based threats.

## 📋 Table of Contents

* **[Quick Reference](/Quick-Reference.md)** - Essential Event IDs and commands cheat sheet
* **[Installation & Setup](/Installation-Setup.md)** - Lab setup and prerequisites  
* **[Threat Overview](/Threat-Overview.md)** - Initial Access, Discovery, Persistence, Credential Theft
* **[Event Fundamentals](/Event-Fundamentals.md)** - Windows Event Log basics and architecture
* **[RDP Detection](/RDP-Detection.md)** - Detecting RDP brute force and breaches (T1133)
* **[Phishing Detection](/Phishing-Detection.md)** - Detecting phishing attachments and execution (T1566)
* **[USB Detection](/USB-Detection.md)** - Detecting removable media attacks (T1091)
* **[Discovery Commands](/Discovery-Commands.md)** - Detecting post-breach enumeration
* **[Persistence - Accounts](/Persistence-Accounts.md)** - Detecting backdoor user accounts (T1136)
* **[Persistence - Services](/Persistence-Services.md)** - Detecting malicious service installation (T1543)
* **[Persistence - Tasks](/Persistence-Tasks.md)** - Detecting scheduled task persistence (T1053)
* **[Credential Theft](/Credential-Theft.md)** - Detecting credential access and exfiltration
* **[SIEM Queries](/SIEM-Queries.md)** - Splunk and ELK detection rules
* **[PowerShell Scripts](/PowerShell-Scripts.md)** - PowerShell detection and analysis scripts
* **[CMD Commands](/CMD-Commands.md)** - Command-line discovery and enumeration
* **[Incident Response](/Incident-Response.md)** - Step-by-step response procedures
* **[Best Practices](/Best-Practices.md)** - Detection and deployment optimization
* **[Troubleshooting](/Troubleshooting.md)** - Common issues and solutions
* **[LICENSE](/LICENSE)** - MIT License

## 🎯 Quick Start

### For Beginners

1. Start with [Quick Reference](/Quick-Reference.md) for Event ID overview
2. Read [Event Fundamentals](/Event-Fundamentals.md) to understand Windows logging
3. Follow [Installation & Setup](/Installation-Setup.md) to prepare lab
4. Practice [RDP Detection](/RDP-Detection.md) with hands-on examples

### For Intermediate Users

1. Study [Threat Overview](/Threat-Overview.md) for complete attack chain
2. Deep dive [RDP Detection](/RDP-Detection.md), [Phishing Detection](/Phishing-Detection.md)
3. Learn [Discovery Commands](/Discovery-Commands.md) for post-breach activity
4. Master [SIEM Queries](/SIEM-Queries.md) for automated detection

### For Advanced Users

1. Explore all [Persistence](/Persistence-Accounts.md) techniques
2. Understand [Credential Theft](/Credential-Theft.md) indicators
3. Deploy with [Best Practices](/Best-Practices.md)
4. Optimize and troubleshoot with [Troubleshooting](/Troubleshooting.md)

## 🔧 Key Topics Covered

### Initial Access Techniques

* **RDP Brute Force (T1133)** - External remote services exploitation
* **Phishing Attachments (T1566)** - Malicious email attachments
* **USB/Removable Media (T1091)** - Infected USB devices

### Post-Compromise Activity

* **Discovery & Enumeration** - whoami, systeminfo, ipconfig, net user
* **Credential Access** - Mimikatz, browser cookies, SSH keys
* **Data Collection** - File access, archiving, staging

### Persistence Mechanisms

* **Backdoor User Accounts (T1136)** - Administrative account creation
* **Service Installation (T1543)** - Malicious Windows services
* **Scheduled Tasks (T1053)** - Task persistence (MOST COMMON)
* **Run Keys & Startup Folder** - User-level persistence

### Detection Methods

* **Windows Event Log Analysis** - Security, System, Application logs
* **Sysmon Monitoring** - Process, file, registry events
* **SIEM Rules** - Splunk, ELK, Graylog queries
* **PowerShell Scripts** - Automated log analysis

## 📊 Windows Event IDs Reference

| Event ID | Event | MITRE | Detection Purpose |
|----------|-------|-------|-------------------|
| 4625 | Failed Logon | T1133 | RDP brute force (50+ fails = alert) |
| 4624 | Successful Logon | T1133 | Confirmed RDP breach |
| 4720 | User Created | T1136 | Backdoor account creation |
| 4732 | User Added to Group | T1136 | Privilege escalation |
| 4697 | Service Installed | T1543 | Service persistence |
| 4698 | Scheduled Task Created | T1053 | Task persistence (MOST COMMON) |
| Sysmon 1 | Process Creation | All | Track process execution |
| Sysmon 11 | File Creation | T1566, T1091 | Track file creation |
| Sysmon 13 | Registry Modification | T1053, T1547 | Track registry changes |

## 🛠️ Tools & Prerequisites

### Required Software

* **Windows Server** 2016+ or Windows 10+ workstation
* **Event Viewer** (built-in)
* **PowerShell 5.0+** (built-in)
* **Sysmon** (optional but recommended)

### Optional Tools

* **Splunk** - SIEM log aggregation
* **ELK Stack** - Open-source SIEM
* **Wireshark** - Network traffic analysis
* **Autoruns** - Startup monitoring

### Lab Requirements

* Access to Windows Security Event Log
* PowerShell execution permissions
* Sample EVTX files for analysis
* Test environment (VM recommended)

## 📝 File Structure

```
Windows-Threat-Detection/
├── README.md                      # Main overview (this file)
├── Quick-Reference.md             # Event ID cheat sheet
├── Installation-Setup.md          # Lab preparation
├── Threat-Overview.md             # Attack timeline and techniques
├── Event-Fundamentals.md          # Windows Event Log basics
├── RDP-Detection.md               # RDP brute force and breach detection
├── Phishing-Detection.md          # Phishing attachment detection
├── USB-Detection.md               # USB/removable media detection
├── Discovery-Commands.md          # Post-breach enumeration detection
├── Persistence-Accounts.md        # Backdoor account detection
├── Persistence-Services.md        # Service persistence detection
├── Persistence-Tasks.md           # Scheduled task persistence detection
├── Credential-Theft.md            # Credential access and exfiltration
├── SIEM-Queries.md                # Splunk and ELK queries
├── PowerShell-Scripts.md          # Detection and analysis scripts
├── CMD-Commands.md                # Discovery and enumeration commands
├── Incident-Response.md           # Response procedures
├── Best-Practices.md              # Optimization and deployment
├── Troubleshooting.md             # Problem solving
├── LICENSE                        # MIT License
└── .gitignore                     # Git configuration
```

## 🚀 Getting Started

### 1. Open Event Viewer
```
eventvwr.msc
```

### 2. Check Security Log
```
Windows Logs → Security
```

### 3. Run PowerShell Query
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625]]" | Select TimeCreated, ID
```

### 4. Enable Sysmon (Optional)
```powershell
.\Sysmon.exe -i -m
```

### 5. Analyze with SIEM
```spl
source="WinEventLog:Security" EventCode=4625 | stats count by src_ip
```

## 📚 Documentation Highlights

### Comprehensive Coverage

* **50+ real-world examples** with actual commands and scripts
* **Attack timelines** for each threat type
* **Detection patterns** showing full attack chains
* **Multiple detection methods** (GUI, CLI, SIEM)
* **Step-by-step procedures** for analysis and response

### Hands-On Learning

* **Lab exercises** for each detection technique
* **PowerShell scripts** ready to copy and run
* **SIEM queries** for automated detection
* **Sample log analysis** with real EVTX files
* **Incident response checklists** for quick reference

### Reference Materials

* **Event ID quick lookup** with descriptions
* **Command cheat sheets** for quick access
* **Rule syntax reference** for all detection methods
* **Troubleshooting flowchart** for common issues
* **MITRE ATT&CK mappings** for each technique

## 🔒 Security Disclaimer

This guide is for **educational and authorized security testing purposes only**.

* Use detection techniques only on systems you own or have authorization to monitor
* Follow all applicable laws and regulations
* Respect privacy and confidentiality
* Obtain proper authorization before deploying
* Document all testing activities
* Follow responsible disclosure practices

## 🤝 Contributing

Contributions welcome! Please feel free to:

* Report errors or clarifications needed
* Suggest new sections or detection techniques
* Share your detection rules and scripts
* Provide feedback on examples
* Contribute new incident response procedures

## 📖 Additional Resources

* [Microsoft Windows Event Logging](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/)
* [Sysmon Documentation](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon)
* [MITRE ATT&CK Framework](https://attack.mitre.org/)
* [Splunk Security Guide](https://docs.splunk.com/Documentation/Splunk)
* [The Art of Memory Forensics](https://www.nostarch.com/malware)

## ⚖️ License

This project is licensed under the MIT License - see the [LICENSE](/LICENSE) file for details.

---

**Version:** 1.0  
**Last Updated:** February 2025  
**Status:** Active Development  
**Maintained By:** Security Community

**Start with [Quick Reference](/Quick-Reference.md) or [Installation & Setup](/Installation-Setup.md)!**
