# ⚡ QUICK REFERENCE CARD - Sysinternals Security Scanner v2.0

## 🚨 EMERGENCY RESPONSES

### 🔴 RANSOMWARE DETECTED
```
1. NGẮT MẠNG NGAY! (rút dây/tắt WiFi)
2. KHÔNG TẮT MÁY
3. Screenshot ransom note
4. ID variant: id-ransomware.malwarehunterteam.com
5. Find decryptor: nomoreransom.org
6. Restore from backup if no decryptor
```

### 🔴 C&C CONNECTION
```
1. NGẮT MẠNG NGAY!
2. Screenshot connection info
3. Note: IP, Port, PID
4. Kill process: taskkill /F /PID <pid>
5. Block IP at firewall
6. Full malware scan
7. Change ALL passwords
```

### 🔴 BACKDOOR LISTENING
```
1. Block port: netsh advfirewall...
2. Kill process
3. Delete malware file
4. Check persistence (autoruns)
5. Full scan
```

---

## 📊 COMMAND CHEAT SHEET

### Network Analysis
```python
from network_analyzer import NetworkAnalyzer
net = NetworkAnalyzer()

# Quick checks
tcp = net.run_tcpview()                    # TCP/UDP connections
dns = net.analyze_dns_cache()              # DNS cache
shares = net.scan_open_shares()            # Network shares
fw = net.analyze_firewall_rules()          # Firewall rules

# WHOIS lookup
whois = net.analyze_whois("8.8.8.8")
```

### Process Analysis
```python
from process_analyzer import ProcessAnalyzer
proc = ProcessAnalyzer()

# Quick checks
ps = proc.scan_processes_pslist()          # Process list
tree = proc.analyze_process_tree()         # Process tree
cpu = proc.analyze_cpu_usage()             # CPU usage

# Dump suspicious process
dump = proc.dump_suspicious_process("1234", "dumps/")
```

### Registry Analysis
```python
from registry_analyzer import RegistryAnalyzer
reg = RegistryAnalyzer()

# Quick checks
pers = reg.scan_persistence_keys()         # Persistence
svc = reg.scan_service_keys()              # Services
ifeo = reg.check_image_file_execution_options()  # IFEO
appinit = reg.check_appinit_dlls()         # AppInit_DLLs
bho = reg.scan_browser_helper_objects()    # BHOs
```

### Disk Analysis
```python
from disk_analyzer import DiskAnalyzer
disk = DiskAnalyzer()

# Quick checks
ransomware = disk.scan_for_ransomware_indicators()
ads = disk.find_alternate_data_streams("C:\\Users")
recent = disk.find_recently_modified_files("C:\\", hours=24)
```

---

## 🔍 THREAT IDENTIFICATION

### Network Threats
| Indicator | Threat | Action |
|-----------|--------|--------|
| Foreign IP + unknown process | C&C | Disconnect network |
| Port 4444, 5555, 31337 | Backdoor | Block port, kill |
| Random domain names | DGA/DNS Tunnel | Block domain |
| Firewall OFF | Exposure | Enable firewall |

### Process Threats
| Indicator | Threat | Action |
|-----------|--------|--------|
| "svchost" from wrong path | Mimicking | Kill, delete |
| 100% CPU unknown process | Cryptominer | Kill, clean |
| winword → cmd → powershell | Macro malware | Kill chain |
| Unsigned in %TEMP% | Malware | Delete |

### Registry Threats
| Indicator | Threat | Action |
|-----------|--------|--------|
| Run key to %TEMP% | Persistence | Remove entry |
| IFEO Debugger set | Hijacking | Delete IFEO |
| AppInit_DLLs enabled | DLL Injection | Disable |
| Service from %APPDATA% | Malicious Service | Stop, delete |

### Disk Threats
| Indicator | Threat | Action |
|-----------|--------|--------|
| .locked, .encrypted files | RANSOMWARE | DISCONNECT NET |
| Non-Zone.Identifier ADS | Hidden malware | Delete ADS |
| 100+ files modified/hour | Encryption | Stop process |
| Executable in %TEMP% | Dropped malware | Delete |

---

## 🛠️ WINDOWS COMMANDS

### Network
```powershell
# Connections
netstat -ano | findstr ESTABLISHED

# Block IP
netsh advfirewall firewall add rule name="Block" dir=out action=block remoteip=1.2.3.4

# Block port
netsh advfirewall firewall add rule name="Block" dir=in action=block protocol=TCP localport=4444

# Disable network
netsh interface set interface "Wi-Fi" disable
```

### Process
```powershell
# Kill process
taskkill /F /PID 1234
taskkill /F /IM malware.exe

# List processes
tasklist /V
wmic process get ProcessId,ParentProcessId,CommandLine

# Find file
where malware.exe
```

### Registry
```powershell
# Backup
reg export "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" backup.reg

# Delete value
reg delete "HKLM\...\Run" /v "Malware" /f

# Query
reg query "HKLM\...\Run"

# AppInit_DLLs disable
reg add "HKLM\...\Windows" /v LoadAppInit_DLLs /t REG_DWORD /d 0 /f
```

### File System
```powershell
# View ADS
more < file.txt:hidden

# Delete ADS
streams64.exe -d file.txt

# Find recent files
forfiles /P C:\Users /S /D +0 /C "cmd /c echo @path"

# Delete file
del /F /Q malware.exe
```

---

## 📋 CHECKLIST: Post-Malware Removal

```
□ Kill malicious processes
□ Delete malware files
□ Remove persistence (Run keys, Services, Tasks)
□ Block C&C IPs/domains
□ Full antivirus scan (multiple engines)
□ Check browser extensions
□ Review installed programs
□ Change ALL passwords
□ Enable 2FA
□ Update Windows
□ Update all software
□ Check backups are clean
□ Monitor for 1-2 weeks
□ Document incident
```

---

## 🎯 SEVERITY LEVELS

| Level | Color | Description | Response Time |
|-------|-------|-------------|---------------|
| **Critical** | 🔴 | Active threat, data at risk | Immediate |
| **High** | 🟠 | Serious threat, needs action | Within 24h |
| **Medium** | 🟡 | Potential threat, monitor | Within week |
| **Low** | 🔵 | Minor issue, recommend fix | When convenient |

---

## 🔗 ESSENTIAL LINKS

### Threat Intelligence
- **VirusTotal**: https://www.virustotal.com/
- **AbuseIPDB**: https://www.abuseipdb.com/
- **AlienVault OTX**: https://otx.alienvault.com/
- **URLhaus**: https://urlhaus.abuse.ch/

### Ransomware
- **NoMoreRansom**: https://www.nomoreransom.org/
- **ID Ransomware**: https://id-ransomware.malwarehunterteam.com/

### Tools
- **Sysinternals**: https://docs.microsoft.com/sysinternals/
- **Process Hacker**: https://processhacker.sourceforge.io/
- **Malwarebytes**: https://www.malwarebytes.com/

### Learning
- **MITRE ATT&CK**: https://attack.mitre.org/
- **Bleeping Computer**: https://www.bleepingcomputer.com/
- **Malwarebytes Blog**: https://blog.malwarebytes.com/

---

## 🆘 WHEN TO GET HELP

### Get professional help if:
- ❌ You're not sure what you're doing
- ❌ Ransomware detected
- ❌ Corporate/business network
- ❌ Critical data at risk
- ❌ Banking/payment info compromised
- ❌ Multiple indicators of compromise
- ❌ Unknown/zero-day malware

### Resources:
- Corporate IT/Security team
- Professional incident response
- Local cybersecurity experts
- Law enforcement (for serious cases)

---

## 💡 GOLDEN RULES

1. **BACKUP FIRST** - Always backup before making changes
2. **VERIFY BEFORE DELETE** - Google unknown files, check VirusTotal
3. **DON'T PANIC** - False positives happen, verify carefully
4. **DOCUMENT EVERYTHING** - Screenshots, logs, timestamps
5. **CHANGE PASSWORDS** - After cleaning malware
6. **LEARN FROM IT** - Understand how it got in
7. **PREVENTION > CURE** - Update, patch, educate

---

## 📱 INCIDENT RESPONSE TEMPLATE

```
INCIDENT LOG
============
Date/Time: _______________
Detected by: _____________

SYMPTOMS:
□ Slow performance
□ Network activity
□ Unknown processes
□ Files encrypted
□ Ransom note
□ Other: _______________

FINDINGS:
Tool: _________________
Threat Type: __________
Severity: _____________

ACTIONS TAKEN:
1. _____________________
2. _____________________
3. _____________________

OUTCOME:
□ Threat removed
□ System clean
□ Restore from backup
□ Reinstall required

LESSONS LEARNED:
_______________________
_______________________

PREVENTION MEASURES:
_______________________
_______________________
```

---

**🛡️ KEEP THIS HANDY! 🛡️**

Print or save this for quick reference during incident response.
