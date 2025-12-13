"""
Threat Database - Definitions and remediation guides
"""

THREAT_DATABASE = {
    "c2_connection": {
        "name": "Command & Control Connection",
        "severity": "critical",
        "category": "network",
        "description": "Process connecting to C&C server - malware receiving commands",
        "risks": [
            "System under remote control",
            "Data exfiltration in progress",
            "Additional malware download",
            "Lateral movement in network"
        ],
        "remediation": [
            {"step": 1, "action": "DISCONNECT NETWORK IMMEDIATELY", 
             "details": ["Unplug network cable", "Disable WiFi", "Isolate from internal network"],
             "warning": "Every second = more data stolen"},
            {"step": 2, "action": "IDENTIFY PROCESS AND IP",
             "details": ["Record PID", "Record IP address and port", "Screenshot evidence"],
             "warning": "Don't kill process yet - collect evidence"},
            {"step": 3, "action": "LOOKUP IP ON THREAT INTEL",
             "details": ["Check AbuseIPDB.com", "Check VirusTotal", "Record all info"],
             "warning": "Document everything"},
            {"step": 4, "action": "KILL PROCESS AND CLEAN",
             "details": ["Kill malicious process", "Delete executable", "Full system scan"],
             "warning": "May need to format if deeply infected"}
        ],
        "prevention": ["Deploy IDS/IPS", "DNS filtering", "Network segmentation", "EDR solution"]
    },
    
    "backdoor_listening": {
        "name": "Backdoor Listening Port",
        "severity": "critical",
        "category": "network",
        "description": "Process listening for incoming connections - backdoor access",
        "risks": ["Remote access for hackers", "Data theft", "Persistent access"],
        "remediation": [
            {"step": 1, "action": "IDENTIFY PROCESS AND PORT",
             "details": ["Record process name and PID", "Record listening port"],
             "warning": "If active connection exists - disconnect network"},
            {"step": 2, "action": "BLOCK PORT AT FIREWALL",
             "details": ["Block inbound port in Windows Firewall", "Block at router"],
             "warning": "Block BEFORE killing process"},
            {"step": 3, "action": "REMOVE BACKDOOR",
             "details": ["Kill process", "Delete executable", "Remove persistence"],
             "warning": "May have multiple backdoors"}
        ],
        "prevention": ["Close unnecessary ports", "Firewall default deny", "Port monitoring"]
    },
    
    "dns_tunneling": {
        "name": "DNS Tunneling / Suspicious DNS",
        "severity": "high",
        "category": "network",
        "description": "Abnormal DNS queries - possible data exfiltration via DNS",
        "risks": ["Bypass firewall via DNS", "Data exfiltration", "C&C communication"],
        "remediation": [
            {"step": 1, "action": "ANALYZE DNS QUERIES",
             "details": ["Check DNS cache", "Look for random-looking domains", "Check query frequency"],
             "warning": "DGA domains are usually long and random"},
            {"step": 2, "action": "BLOCK MALICIOUS DOMAINS",
             "details": ["Add to DNS blacklist", "Use DNS filtering service"],
             "warning": "Backup DNS cache before flush"}
        ],
        "prevention": ["DNS filtering (Quad9, Cloudflare)", "Monitor DNS traffic", "DNSSEC"]
    },
    
    "process_injection": {
        "name": "Process Injection",
        "severity": "critical",
        "category": "process",
        "description": "Malware injecting code into legitimate process",
        "risks": ["Bypass antivirus", "Credential theft", "Keylogging", "Privilege escalation"],
        "remediation": [
            {"step": 1, "action": "IDENTIFY INJECTED PROCESS",
             "details": ["Use Process Explorer to view threads", "Check loaded DLLs"],
             "warning": "Injected code usually in remote threads"},
            {"step": 2, "action": "DUMP MEMORY",
             "details": ["Use ProcDump", "Analyze with debugger", "Extract IOCs"],
             "warning": "Requires reverse engineering knowledge"},
            {"step": 3, "action": "TERMINATE AND CLEAN",
             "details": ["Kill both injector and injected process", "Delete malware", "Full scan"],
             "warning": "Reboot may help clear injection"}
        ],
        "prevention": ["Windows Defender Exploit Protection", "DEP", "ASLR", "EDR"]
    },
    
    "cryptominer": {
        "name": "Cryptocurrency Miner",
        "severity": "high",
        "category": "process",
        "description": "Malware mining cryptocurrency using your CPU/GPU",
        "risks": ["100% CPU/GPU usage", "System slowdown", "Overheating", "High electricity"],
        "remediation": [
            {"step": 1, "action": "IDENTIFY MINER PROCESS",
             "details": ["Sort Task Manager by CPU%", "Find sustained high CPU process"],
             "warning": "Miner may disguise as system process"},
            {"step": 2, "action": "KILL PROCESS",
             "details": ["End task in Task Manager", "Use Process Hacker if needed"],
             "warning": "Miner may auto-restart"},
            {"step": 3, "action": "DELETE MALWARE",
             "details": ["Find and delete executable", "Remove persistence", "Check browser extensions"],
             "warning": "May be browser-based cryptojacking"}
        ],
        "prevention": ["Antivirus real-time", "Ad blocker", "Monitor CPU usage"]
    },
    
    "registry_persistence": {
        "name": "Registry Persistence",
        "severity": "high",
        "category": "registry",
        "description": "Malware using registry for auto-start persistence",
        "risks": ["Auto-run on boot", "Hard to remove", "Can recreate after deletion"],
        "remediation": [
            {"step": 1, "action": "IDENTIFY REGISTRY KEYS",
             "details": ["Use Autoruns to view all", "Export keys as backup"],
             "warning": "Export before modifying registry"},
            {"step": 2, "action": "DISABLE ENTRIES",
             "details": ["Uncheck in Autoruns", "Reboot and verify"],
             "warning": "Don't delete system keys"},
            {"step": 3, "action": "DELETE KEYS AND FILES",
             "details": ["Delete registry keys", "Delete referenced executables", "Full scan"],
             "warning": "Backup registry first"}
        ],
        "prevention": ["Registry monitoring", "Least privilege", "Regular Autoruns scans"]
    },
    
    "ifeo_hijack": {
        "name": "IFEO Hijacking",
        "severity": "critical",
        "category": "registry",
        "description": "Image File Execution Options used to hijack process execution",
        "risks": ["Redirect process execution", "Disable security tools", "Persistent access"],
        "remediation": [
            {"step": 1, "action": "CHECK IFEO KEYS",
             "details": ["Look for Debugger values", "Verify legitimacy"],
             "warning": "Some IFEO entries are legitimate (debuggers)"},
            {"step": 2, "action": "DELETE MALICIOUS IFEO",
             "details": ["Delete Debugger value", "Test target application"],
             "warning": "Verify app works normally after"}
        ],
        "prevention": ["Monitor IFEO changes", "Registry auditing", "EDR detection"]
    },
    
    "ransomware_detected": {
        "name": "RANSOMWARE INFECTION",
        "severity": "critical",
        "category": "disk",
        "description": "Ransomware detected - files being encrypted",
        "risks": ["ALL FILES ENCRYPTED", "PERMANENT DATA LOSS", "Ransom demand", "Network spread"],
        "remediation": [
            {"step": 1, "action": "DISCONNECT NETWORK - ABSOLUTE PRIORITY",
             "details": ["UNPLUG NETWORK CABLE NOW", "Disable WiFi", "Disconnect USB drives"],
             "warning": "EVERY SECOND = MORE FILES ENCRYPTED"},
            {"step": 2, "action": "ASSESS DAMAGE",
             "details": ["Count encrypted files", "Read ransom note", "Identify variant", "Check backups"],
             "warning": "DO NOT PAY RANSOM"},
            {"step": 3, "action": "FIND DECRYPTOR",
             "details": ["Check NoMoreRansom.org", "Google variant name", "Try Emsisoft/Kaspersky tools"],
             "warning": "Only use decryptors from trusted sources"},
            {"step": 4, "action": "RESTORE FROM BACKUP",
             "details": ["Verify backup integrity", "Format infected drive", "Reinstall OS", "Restore data"],
             "warning": "Ensure backup is not infected"}
        ],
        "prevention": ["3-2-1 Backup rule", "Offline backups", "EDR", "Email filtering", "Patch management"]
    },
    
    "ads_malware": {
        "name": "Malware in Alternate Data Stream",
        "severity": "high",
        "category": "disk",
        "description": "Malware hidden in NTFS Alternate Data Stream",
        "risks": ["Hidden from user", "Bypass antivirus", "Persistent storage"],
        "remediation": [
            {"step": 1, "action": "IDENTIFY ADS",
             "details": ["Use streams tool to list", "Check stream size"],
             "warning": "Zone.Identifier is normal"},
            {"step": 2, "action": "ANALYZE CONTENT",
             "details": ["Read with notepad file:stream", "Scan if binary"],
             "warning": "DO NOT execute code from ADS"},
            {"step": 3, "action": "DELETE MALICIOUS ADS",
             "details": ["Use streams -d to delete", "Or copy to FAT32 (auto removes ADS)"],
             "warning": "Backup file before deleting ADS"}
        ],
        "prevention": ["Regular ADS scanning", "Antivirus with ADS support"]
    },
    
    "mass_file_modification": {
        "name": "Mass File Modification",
        "severity": "critical",
        "category": "disk",
        "description": "Hundreds of files modified simultaneously - ransomware indicator",
        "risks": ["Ransomware active", "Data loss imminent", "Immediate action needed"],
        "remediation": [
            {"step": 1, "action": "POWER OFF IF ENCRYPTION ACTIVE",
             "details": ["Hold power button 10 seconds", "Boot to Safe Mode or Linux"],
             "warning": "Extreme measure - only if seeing active encryption"},
            {"step": 2, "action": "IDENTIFY CAUSING PROCESS",
             "details": ["Sort Task Manager by Disk%", "Kill suspicious process"],
             "warning": "Every second delay = more files lost"},
            {"step": 3, "action": "FOLLOW RANSOMWARE PROCEDURES",
             "details": ["See ransomware_detected remediation"],
             "warning": "Treat as ransomware until proven otherwise"}
        ],
        "prevention": ["Ransomware protection", "Controlled Folder Access", "Real-time backup"]
    },
    
    "malware_detected": {
        "name": "Malware Detected",
        "severity": "high",
        "category": "virus",
        "description": "Malware detected by signature or heuristic scan",
        "risks": ["System compromise", "Data theft", "Further infection"],
        "remediation": [
            {"step": 1, "action": "QUARANTINE FILE",
             "details": ["Move to quarantine", "Prevent execution"],
             "warning": "Don't delete immediately - may need for analysis"},
            {"step": 2, "action": "SCAN SYSTEM",
             "details": ["Full antivirus scan", "Use multiple scanners"],
             "warning": "May have additional infections"},
            {"step": 3, "action": "REMOVE PERSISTENCE",
             "details": ["Check startup items", "Check scheduled tasks", "Check services"],
             "warning": "Malware often has multiple persistence mechanisms"}
        ],
        "prevention": ["Antivirus real-time", "Don't download from untrusted sources", "Keep software updated"]
    },
    
    "firewall_disabled": {
        "name": "Firewall Disabled",
        "severity": "critical",
        "category": "network",
        "description": "Windows Firewall is turned off - system vulnerable",
        "risks": ["No network protection", "Easy target for attacks", "Worm propagation"],
        "remediation": [
            {"step": 1, "action": "ENABLE FIREWALL",
             "details": ["Open Windows Security", "Turn on firewall for all profiles"],
             "warning": "Check why it was disabled - may be malware"},
            {"step": 2, "action": "SCAN FOR MALWARE",
             "details": ["Some malware disables firewall", "Full system scan"],
             "warning": "Re-enable firewall first"}
        ],
        "prevention": ["Monitor firewall status", "Group Policy enforcement", "EDR alerts"]
    }
}


def get_threat_by_category(category: str) -> dict:
    """Get all threats by category"""
    return {k: v for k, v in THREAT_DATABASE.items() if v.get("category") == category}


def get_critical_threats() -> dict:
    """Get all critical severity threats"""
    return {k: v for k, v in THREAT_DATABASE.items() if v.get("severity") == "critical"}
