# 🎯 HƯỚNG DẪN SỬ DỤNG NÂNG CAO - v2.0

## 📖 MỤC LỤC

1. [Network Analyzer](#network-analyzer)
2. [Process Analyzer](#process-analyzer)
3. [Registry Analyzer](#registry-analyzer)
4. [Disk Analyzer](#disk-analyzer)
5. [Tích Hợp Modules](#tích-hợp-modules)
6. [Kịch Bản Thực Tế](#kịch-bản-thực-tế)

---

## 🌐 NETWORK ANALYZER

### Quick Start

```python
from network_analyzer import NetworkAnalyzer

# Khởi tạo
analyzer = NetworkAnalyzer()

# Quét toàn diện
results = analyzer.full_network_scan()

# Hoặc quét riêng từng phần
tcp_results = analyzer.run_tcpview()
dns_results = analyzer.analyze_dns_cache()
shares = analyzer.scan_open_shares()
firewall = analyzer.analyze_firewall_rules()
```

### Scenarios

#### 1. Phát hiện C&C Connection

```python
# Quét connections
results = analyzer.run_tcpview()

# Kiểm tra suspicious connections
for conn in results['suspicious_connections']:
    print(f"⚠️ Suspicious: {conn['foreign_address']}")
    print(f"   Process: {conn['pid']}")

    # WHOIS lookup
    ip = conn['foreign_address'].split(':')[0]
    whois = analyzer.analyze_whois(ip)
    print(f"   Country: {whois['info'].get('Country')}")
```

**Hành động:**
1. Nếu IP từ nước lạ + process không rõ → NGẮT MẠNG
2. Kill process: `taskkill /F /PID <pid>`
3. Block IP: `netsh advfirewall firewall add rule name="Block Malicious IP" dir=out action=block remoteip=<ip>`

#### 2. Tìm Backdoor Listening

```python
results = analyzer.run_tcpview()

# Check suspicious ports
for port_info in results['suspicious_ports']:
    print(f"🚨 Port {port_info['port']}: {port_info['description']}")
    print(f"   PID: {port_info['pid']}")
```

**Hành động:**
1. Xác định process: `tasklist /FI "PID eq <pid>"`
2. Block port: `netsh advfirewall firewall add rule name="Block Port" dir=in action=block protocol=TCP localport=<port>`
3. Kill process và remove malware

#### 3. DNS Tunneling Detection

```python
dns = analyzer.analyze_dns_cache()

for domain in dns['suspicious_domains']:
    print(f"🔍 Suspicious: {domain['domain']}")
    print(f"   Reason: {domain['reason']}")
```

---

## ⚙️ PROCESS ANALYZER

### Quick Start

```python
from process_analyzer import ProcessAnalyzer

analyzer = ProcessAnalyzer()

# Full scan
results = analyzer.full_process_scan()

# Specific scans
processes = analyzer.scan_processes_pslist()
tree = analyzer.analyze_process_tree()
handles = analyzer.scan_process_handles()
cpu = analyzer.analyze_cpu_usage()
```

### Scenarios

#### 1. Phát hiện Process Injection

```python
# Scan processes
results = analyzer.scan_processes_pslist()

for proc in results['suspicious_processes']:
    if "similar to system process" in str(proc['reasons']):
        print(f"⚠️ Possible mimicking: {proc['name']}")

        # Dump memory
        dump = analyzer.dump_suspicious_process(proc['pid'])
        print(f"   Dumped to: {dump['dump_file']}")
```

**Phân tích dump:**
```bash
# Strings analysis
strings process_1234.dmp | grep -i "http\|cmd\|powershell"

# Upload to VirusTotal (manually)
```

#### 2. Cryptominer Detection

```python
cpu_results = analyzer.analyze_cpu_usage()

for proc in cpu_results['suspicious_high_cpu']:
    print(f"🔥 High CPU: {proc['name']} ({proc['cpu_percent']}%)")
    print(f"   Reason: {proc['reason']}")
```

**Hành động:**
```powershell
# Kill miner
taskkill /F /IM <process_name>

# Find and delete
where <process_name>
del /F /Q <path>

# Check startup
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Run
```

#### 3. Process Tree Analysis

```python
tree = analyzer.analyze_process_tree()

for rel in tree['suspicious_relationships']:
    print(f"⚠️ Unusual: {rel['name']}")
    print(f"   Parent: {rel['parent_pid']}")
    print(f"   Reason: {rel['reason']}")
```

**Example:** `WINWORD.EXE` → `cmd.exe` → `powershell.exe`
→ Macro malware!

---

## 📝 REGISTRY ANALYZER

### Quick Start

```python
from registry_analyzer import RegistryAnalyzer

analyzer = RegistryAnalyzer()

# Full scan
results = analyzer.full_registry_scan()

# Specific scans
persistence = analyzer.scan_persistence_keys()
services = analyzer.scan_service_keys()
ifeo = analyzer.check_image_file_execution_options()
appinit = analyzer.check_appinit_dlls()
bho = analyzer.scan_browser_helper_objects()
```

### Scenarios

#### 1. Remove Persistence

```python
persistence = analyzer.scan_persistence_keys()

for entry in persistence['suspicious_entries']:
    print(f"⚠️ Suspicious autorun:")
    print(f"   Key: {entry['key']}")
    print(f"   Name: {entry['name']}")
    print(f"   Data: {entry['data']}")
    print(f"   Reasons: {entry['reasons']}")
```

**Hành động:**
```powershell
# Backup first
reg export "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" run_backup.reg

# Delete value
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "<ValueName>" /f

# Or use Autoruns GUI
.\SysinternalsSuite\Autoruns64.exe
```

#### 2. IFEO Hijacking

```python
ifeo = analyzer.check_image_file_execution_options()

for entry in ifeo['suspicious_entries']:
    print(f"🚨 IFEO Hijack:")
    print(f"   Target: {entry['target']}")
    print(f"   Debugger: {entry['debugger']}")
```

**Hành động:**
```powershell
# Remove IFEO
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<target>" /v Debugger /f
```

#### 3. AppInit_DLLs

```python
appinit = analyzer.check_appinit_dlls()

if appinit['enabled']:
    print("🚨 AppInit_DLLs ENABLED!")
    print(f"   DLLs: {appinit['dlls']}")
```

**Hành động:**
```powershell
# Disable
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v LoadAppInit_DLLs /t REG_DWORD /d 0 /f

# Clear DLLs
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs /t REG_SZ /d "" /f
```

---

## 💾 DISK ANALYZER

### Quick Start

```python
from disk_analyzer import DiskAnalyzer

analyzer = DiskAnalyzer()

# Full scan
results = analyzer.full_disk_scan()

# Specific scans
ransomware = analyzer.scan_for_ransomware_indicators()
ads = analyzer.find_alternate_data_streams("C:\\Users\\Admin\\Documents")
recent = analyzer.find_recently_modified_files("C:\\Users\\Admin", hours=24)
```

### Scenarios

#### 1. 🚨 RANSOMWARE DETECTION 🚨

```python
ransomware = analyzer.scan_for_ransomware_indicators()

if ransomware['risk_level'] == 'CRITICAL':
    print("🚨🚨🚨 RANSOMWARE DETECTED! 🚨🚨🚨")

    print(f"\nEncrypted files: {len(ransomware['ransomware_indicators'])}")
    for indicator in ransomware['ransomware_indicators'][:10]:
        print(f"  - {indicator['path']}")
        print(f"    Extension: {indicator['extension']}")

    print(f"\nRansom notes: {len(ransomware['ransom_notes'])}")
    for note in ransomware['ransom_notes']:
        print(f"  - {note['path']}")
        print(f"    Preview: {note['content_preview']}")
```

**HÀNH ĐỘNG NGAY:**
```
1. NGẮT MẠNG NGAY (rút dây/tắt WiFi)
2. KHÔNG TẮT MÁY
3. Chụp ảnh màn hình ransom note
4. Identify ransomware variant:
   - https://id-ransomware.malwarehunterteam.com/
5. Tìm decryptor:
   - https://www.nomoreransom.org/
6. Nếu không có decryptor → Restore từ backup
7. Format và reinstall nếu cần
```

#### 2. ADS Malware

```python
ads = analyzer.find_alternate_data_streams("C:\\Users")

for stream in ads['suspicious_streams']:
    print(f"⚠️ Suspicious ADS:")
    print(f"   File: {stream['file']}")
    print(f"   Stream: {stream['stream']}")
    print(f"   Size: {stream['size']}")
```

**Hành động:**
```powershell
# View ADS content
more < "C:\path\to\file:streamname"

# Or with notepad
notepad "C:\path\to\file:streamname"

# Delete ADS
.\SysinternalsSuite\streams64.exe -d "C:\path\to\file"

# Or
Remove-Item -Path "C:\path\to\file" -Stream "streamname"
```

#### 3. Mass File Modification

```python
recent = analyzer.find_recently_modified_files("C:\\Users\\Admin\\Documents", hours=1)

if recent['mass_modification']:
    print(f"🚨 {recent['total_recent_files']} files modified in 1 hour!")
    print("   Possible ransomware encryption in progress!")
```

**Hành động:**
```
1. TẮT MÁY NGAY (hold power button)
2. Boot vào Safe Mode
3. Identify malicious process
4. Follow ransomware procedures
```

---

## 🔗 TÍCH HỢP MODULES

### Master Scan Script

```python
from network_analyzer import NetworkAnalyzer
from process_analyzer import ProcessAnalyzer
from registry_analyzer import RegistryAnalyzer
from disk_analyzer import DiskAnalyzer
from datetime import datetime
import json

def comprehensive_scan():
    """Quét toàn diện với tất cả modules"""

    print("="*60)
    print("COMPREHENSIVE SECURITY SCAN")
    print("="*60)
    print(f"Start time: {datetime.now()}\n")

    results = {
        "timestamp": datetime.now().isoformat(),
        "scans": {}
    }

    # 1. Network
    print("\n[1/4] NETWORK ANALYSIS")
    net = NetworkAnalyzer()
    results["scans"]["network"] = net.full_network_scan()

    # 2. Processes
    print("\n[2/4] PROCESS ANALYSIS")
    proc = ProcessAnalyzer()
    results["scans"]["process"] = proc.full_process_scan()

    # 3. Registry
    print("\n[3/4] REGISTRY ANALYSIS")
    reg = RegistryAnalyzer()
    results["scans"]["registry"] = reg.full_registry_scan()

    # 4. Disk
    print("\n[4/4] DISK ANALYSIS")
    disk = DiskAnalyzer()
    results["scans"]["disk"] = disk.full_disk_scan()

    # Save results
    output_file = f"comprehensive_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"\n✅ Results saved to: {output_file}")

    # Summary
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)

    # Network
    net_susp = len(results["scans"]["network"]["scans"]["tcpview"].get("suspicious_connections", []))
    print(f"Network: {net_susp} suspicious connections")

    # Process
    proc_susp = len(results["scans"]["process"]["scans"]["pslist"].get("suspicious_processes", []))
    print(f"Process: {proc_susp} suspicious processes")

    # Registry
    reg_susp = len(results["scans"]["registry"]["scans"]["persistence"].get("suspicious_entries", []))
    print(f"Registry: {reg_susp} suspicious entries")

    # Disk
    ransomware_risk = results["scans"]["disk"]["scans"]["ransomware"].get("risk_level", "UNKNOWN")
    print(f"Disk: Ransomware risk = {ransomware_risk}")

    return results

if __name__ == "__main__":
    comprehensive_scan()
```

---

## 🎬 KỊCH BẢN THỰC TẾ

### Scenario 1: Nghi ngờ bị hack

```python
# 1. Network check
net = NetworkAnalyzer()
tcp = net.run_tcpview()

suspicious_found = False

# Check for C&C connections
if tcp['suspicious_connections']:
    print("🚨 Found suspicious connections!")
    suspicious_found = True

    for conn in tcp['suspicious_connections']:
        print(f"  IP: {conn['foreign_address']}")
        print(f"  PID: {conn['pid']}")

# Check for backdoors
if tcp['suspicious_ports']:
    print("🚨 Found suspicious listening ports!")
    suspicious_found = True

if suspicious_found:
    response = input("\n⚠️ Ngắt mạng ngay? (y/n): ")
    if response.lower() == 'y':
        os.system("netsh interface set interface Wi-Fi disable")
        print("✅ Đã ngắt mạng")
```

### Scenario 2: Máy chạy chậm

```python
# Check for cryptominer
proc = ProcessAnalyzer()
cpu = proc.analyze_cpu_usage()

for p in cpu['suspicious_high_cpu']:
    print(f"⚠️ {p['name']}: {p['cpu_percent']}%")
    print(f"   {p['reason']}")

    pid_to_kill = input(f"   Kill process? (PID or 'n'): ")
    if pid_to_kill != 'n':
        os.system(f"taskkill /F /PID {pid_to_kill}")
```

### Scenario 3: Files bị encrypt

```python
# EMERGENCY RANSOMWARE CHECK
disk = DiskAnalyzer()
ransomware = disk.scan_for_ransomware_indicators()

if ransomware['risk_level'] == 'CRITICAL':
    print("\n" + "="*60)
    print("🚨🚨🚨 RANSOMWARE ALERT 🚨🚨🚨")
    print("="*60)

    print("\nIMEDIATE ACTIONS:")
    print("1. NGẮT MẠNG NGAY (đang thực hiện...)")
    os.system("netsh interface set interface Wi-Fi disable")

    print("2. Encrypted files found:")
    for indicator in ransomware['ransomware_indicators'][:5]:
        print(f"   - {indicator['path']}")

    print("\n3. Ransom notes:")
    for note in ransomware['ransom_notes']:
        print(f"   - {note['path']}")

    print("\n4. NEXT STEPS:")
    print("   - Identify variant: https://id-ransomware.malwarehunterteam.com/")
    print("   - Find decryptor: https://www.nomoreransom.org/")
    print("   - Restore from backup if no decryptor")

    input("\nPress Enter to continue...")
```

---

## 💡 TIPS & BEST PRACTICES

### 1. Chạy với Admin Rights

```python
import ctypes
import sys

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

if not is_admin():
    print("⚠️ Cần quyền Administrator!")
    print("   Click phải script → Run as administrator")
    sys.exit(1)
```

### 2. Logging

```python
import logging

logging.basicConfig(
    filename=f'scan_{datetime.now().strftime("%Y%m%d")}.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

logging.info("Scan started")
# ... your code ...
logging.info("Scan completed")
```

### 3. Scheduled Scans

```powershell
# Create scheduled task
schtasks /create /tn "SecurityScan" /tr "python C:\ITbaomat\comprehensive_scan.py" /sc daily /st 02:00 /ru SYSTEM
```

### 4. Error Handling

```python
try:
    results = analyzer.full_scan()
except PermissionError:
    print("⚠️ Permission denied - run as admin")
except TimeoutError:
    print("⚠️ Scan timeout - system too busy")
except Exception as e:
    print(f"❌ Error: {e}")
    logging.exception("Scan failed")
```

---

## 🆘 TROUBLESHOOTING

### Issue: "Access Denied"
→ Chạy với Administrator rights

### Issue: Scan quá chậm
→ Dùng Quick Scan hoặc Custom Scan với ít tools hơn

### Issue: False positives
→ Google file name, check VirusTotal hash

### Issue: Can't kill process
→ Dùng Process Hacker hoặc reboot Safe Mode

---

## 📚 TÀI LIỆU THAM KHẢO

- [Sysinternals Official Docs](https://docs.microsoft.com/sysinternals/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [NoMoreRansom](https://www.nomoreransom.org/)
- [VirusTotal](https://www.virustotal.com/)
- [AbuseIPDB](https://www.abuseipdb.com/)

---

**🛡️ STAY VIGILANT! 🛡️**
