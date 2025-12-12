# PROJECT STRUCTURE - Sysinternals Security Scanner v2.1

## Overview
Clean project structure with Virus Scanner module.

---

## Directory Structure

```
ITbaomat/
├── 📁 SysinternalsSuite/          - Microsoft Sysinternals tools
├── 📁 dist/                       - Production build
│   └── SysinternalsSecurityScanner_v2/
│       ├── SysinternalsSecurityScanner_v2.exe
│       ├── RUN_AS_ADMIN_v2.bat
│       ├── README_v2.txt
│       └── _internal/
├── 📁 docs/                       - Documentation
├── 📁 reports/                    - Generated scan reports
├── 📁 quarantine/                 - Isolated virus files
│
├── 📄 Core Modules:
│   ├── security_scanner.py        - Main scanning engine
│   ├── threat_analyzer.py         - Threat analysis
│   └── report_generator.py        - HTML/Text/JSON reports
│
├── 📄 Advanced Modules (v2.0):
│   ├── network_analyzer.py        - Network threat detection
│   ├── process_analyzer.py        - Process forensics
│   ├── registry_analyzer.py       - Registry persistence
│   ├── disk_analyzer.py           - Ransomware detection
│   └── advanced_threat_database.py - 21+ threats
│
├── 📄 Virus Scanner (v2.1):
│   └── virus_scanner.py           - Virus detection & quarantine
│
├── 📄 GUI Application:
│   └── main_gui_v2.py             - v2.1 GUI (10 tabs)
│
├── 📄 Configuration & Build:
│   ├── sysinternals_config.json   - Tool configuration
│   ├── build_app_v2.spec          - v2.1 build spec
│   └── requirements.txt           - Dependencies
│
└── 📄 Documentation:
    ├── README.md                  - Main documentation
    └── PROJECT_STRUCTURE.md       - This file
```

---

## Production Build

**Ready for Distribution:**
```
📦 dist/SysinternalsSecurityScanner_v2/
```

**To run:**
```
dist\SysinternalsSecurityScanner_v2\RUN_AS_ADMIN_v2.bat
```

**To rebuild:**
```bash
python -m PyInstaller build_app_v2.spec --clean
```

---

## Module Summary

| Module | Description |
|--------|-------------|
| security_scanner.py | Core Sysinternals integration |
| threat_analyzer.py | Threat detection engine |
| report_generator.py | Report generation |
| network_analyzer.py | Network analysis |
| process_analyzer.py | Process forensics |
| registry_analyzer.py | Registry scanning |
| disk_analyzer.py | Disk/Ransomware detection |
| advanced_threat_database.py | Threat definitions |
| virus_scanner.py | Virus detection & quarantine |
| main_gui_v2.py | GUI application (10 tabs) |

## Virus Scanner Features

- **Signature-based detection**: MD5/SHA256 hash matching
- **Heuristic detection**: Suspicious patterns, API calls
- **PE Analysis**: Packed executables, high entropy
- **Script Analysis**: PowerShell, Batch, VBScript
- **Ransomware detection**: Known extensions
- **Quarantine management**: Isolate, restore, delete

---

**Last Updated:** December 2025
**Version:** 2.1 Advanced Edition + Virus Scanner
