# Best Practices for Detection & Response

## Detection Tuning

### Alert Thresholds

✅ **RDP Brute Force:** 50+ failed attempts in 5 minutes = ALERT  
✅ **Event 4720 + 4732:** Account created then made admin within 2 min = ESCALATE  
✅ **Event 4698 with startup trigger:** Schedule task at startup = CRITICAL  
✅ **Sysmon process from Downloads:** Executable in Downloads folder = INVESTIGATE  

### Monitoring Best Practices

✅ Enable Event ID logging: 4625, 4624, 4720, 4732, 4697, 4698  
✅ Enable Sysmon: Process (1), File (11), Registry (13)  
✅ Set alert baseline: Understand normal behavior first  
✅ Review logs daily: Early detection critical  
✅ Archive logs: 90+ days retention  

### Response Best Practices

✅ Document everything: Screenshots, timestamps, evidence  
✅ Preserve logs: Before making changes  
✅ Isolate immediately: Don't investigate on live system  
✅ Collect evidence first: Before remediation  
✅ Password reset all accounts: After breach confirmed  

## Deployment Recommendations

### Small Environment (<50 systems)

- Use Event Viewer directly
- Set up basic PowerShell scripts
- Manual log review daily
- Excel-based incident tracking

### Medium Environment (50-500 systems)

- Deploy Sysmon to all systems
- Use SIEM (Splunk/ELK)
- Automated alerting on thresholds
- SOAR for response automation

### Large Environment (500+ systems)

- Centralized log aggregation
- Advanced SIEM correlation
- EDR (Endpoint Detection & Response)
- 24/7 SOC monitoring

