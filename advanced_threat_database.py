"""
Advanced Threat Database - Mở rộng cho threat_analyzer
Chứa 15+ loại mối đe dọa mới từ các modules chuyên sâu
"""

ADVANCED_THREATS = {
    # ========== NETWORK THREATS ==========
    "c2_connection": {
        "name": "Kết nối Command & Control Server",
        "severity": "critical",
        "category": "network",
        "description": "Process đang kết nối đến C&C server - dấu hiệu malware đang nhận lệnh từ hacker",
        "risks": [
            "Hệ thống đang bị kiểm soát từ xa",
            "Data exfiltration - dữ liệu đang bị đánh cắp",
            "Nhận lệnh download malware bổ sung",
            "Lateral movement trong mạng nội bộ",
            "Tham gia botnet DDoS"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "NGẮT MẠNG NGAY LẬP TỨC",
                "details": [
                    "Rút dây mạng hoặc tắt WiFi NGAY",
                    "Cô lập máy khỏi mạng nội bộ",
                    "KHÔNG tắt máy (mất evidence)",
                    "Ghi nhận thời gian phát hiện"
                ],
                "warning": "MỖI GIÂY TRUYỀN DỮ LIỆU = MẤT DỮ LIỆU"
            },
            {
                "step": 2,
                "action": "XÁC ĐỊNH PROCESS VÀ IP",
                "details": [
                    "Ghi lại PID của process",
                    "Ghi lại IP address và port của C&C",
                    "Screenshot các thông tin",
                    "Dump memory của process (ProcDump)"
                ],
                "warning": "KHÔNG kill process ngay - cần thu thập evidence"
            },
            {
                "step": 3,
                "action": "TRA IP TRÊN THREAT INTELLIGENCE",
                "details": [
                    "AbuseIPDB.com - kiểm tra IP độc hại",
                    "VirusTotal - scan IP",
                    "AlienVault OTX - threat intel",
                    "Ghi nhận country, ISP, organization"
                ],
                "warning": "Chụp screenshot mọi thông tin"
            },
            {
                "step": 4,
                "action": "KILL PROCESS VÀ CLEAN",
                "details": [
                    "Kill process độc hại",
                    "Xóa file executable",
                    "Scan full system với nhiều antivirus",
                    "Kiểm tra persistence mechanisms",
                    "Remove scheduled tasks"
                ],
                "warning": "Có thể cần format nếu nhiễm sâu"
            },
            {
                "step": 5,
                "action": "ĐỔI TẤT CẢ MẬT KHẨU",
                "details": [
                    "Email, banking, social media",
                    "Domain admin (nếu là doanh nghiệp)",
                    "VPN, remote access",
                    "Enable 2FA cho tất cả"
                ],
                "warning": "GIẢ ĐỊNH mật khẩu đã bị đánh cắp"
            }
        ],
        "prevention": [
            "Deploy IDS/IPS",
            "DNS filtering (Quad9, Cloudflare)",
            "Firewall whitelist approach",
            "Network segmentation",
            "EDR/XDR solution",
            "User training về phishing"
        ]
    },

    "backdoor_listening": {
        "name": "Backdoor đang lắng nghe (Listening Port)",
        "severity": "critical",
        "category": "network",
        "description": "Process đang mở port lắng nghe kết nối từ bên ngoài - backdoor cho phép hacker truy cập",
        "risks": [
            "Hacker có thể kết nối vào bất cứ lúc nào",
            "Remote code execution",
            "Data theft",
            "Pivot point cho lateral movement",
            "Persistent access"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "XÁC ĐỊNH PROCESS VÀ PORT",
                "details": [
                    "Ghi lại process name và PID",
                    "Ghi lại port number đang listen",
                    "Kiểm tra có kết nối active không",
                    "Screenshot netstat output"
                ],
                "warning": "Nếu có active connection - NGẮT MẠNG NGAY"
            },
            {
                "step": 2,
                "action": "BLOCK PORT TẠI FIREWALL",
                "details": [
                    "Windows Firewall: Block inbound port",
                    "Router: Block port forwarding",
                    "Network firewall: Block port",
                    "Verify port đã bị block"
                ],
                "warning": "Block port TRƯỚC KHI kill process"
            },
            {
                "step": 3,
                "action": "PHÂN TÍCH PROCESS",
                "details": [
                    "Dump memory với ProcDump",
                    "Kiểm tra chữ ký số",
                    "Upload lên VirusTotal",
                    "Strings analysis để tìm IP/domain"
                ],
                "warning": "Backup dump file để điều tra sau"
            },
            {
                "step": 4,
                "action": "REMOVE BACKDOOR",
                "details": [
                    "Kill process",
                    "Xóa file executable",
                    "Remove persistence (autoruns, services)",
                    "Scan full system",
                    "Kiểm tra scheduled tasks"
                ],
                "warning": "Có thể có multiple backdoors"
            }
        ],
        "prevention": [
            "Close unnecessary ports",
            "Firewall default deny inbound",
            "Port scanning định kỳ",
            "Monitor new listening ports",
            "Application whitelisting"
        ]
    },

    "dns_tunneling": {
        "name": "DNS Tunneling / Suspicious DNS",
        "severity": "high",
        "category": "network",
        "description": "DNS queries bất thường - có thể là DNS tunneling để exfiltrate data hoặc kết nối C&C",
        "risks": [
            "Bypass firewall qua DNS",
            "Data exfiltration qua DNS queries",
            "C&C communication",
            "DGA (Domain Generation Algorithm)"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "PHÂN TÍCH DNS QUERIES",
                "details": [
                    "Xem DNS cache (ipconfig /displaydns)",
                    "Tìm domain names bất thường",
                    "Kiểm tra query frequency",
                    "Look for random-looking domains"
                ],
                "warning": "DGA domains thường dài và random"
            },
            {
                "step": 2,
                "action": "BLOCK MALICIOUS DOMAINS",
                "details": [
                    "Add vào DNS blacklist",
                    "Use DNS filtering service",
                    "Block tại firewall",
                    "Flush DNS cache"
                ],
                "warning": "Backup DNS cache trước khi flush"
            }
        ],
        "prevention": [
            "DNS filtering (Quad9, Cloudflare)",
            "Monitor DNS traffic",
            "Block DGA domains",
            "DNS security extensions (DNSSEC)"
        ]
    },

    # ========== PROCESS THREATS ==========
    "process_injection": {
        "name": "Process Injection",
        "severity": "critical",
        "category": "process",
        "description": "Malware inject code vào process hợp pháp để ẩn mình và bypass security",
        "risks": [
            "Bypass antivirus detection",
            "Steal credentials từ memory",
            "Keylogging",
            "Screenshot capture",
            "Process privilege escalation"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "XÁC ĐỊNH PROCESS BỊ INJECT",
                "details": [
                    "Dùng Process Explorer xem Threads",
                    "Kiểm tra DLLs loaded bất thường",
                    "Xem Memory regions không mapped",
                    "Identify injector process"
                ],
                "warning": "Injected code thường ở remote threads"
            },
            {
                "step": 2,
                "action": "DUMP MEMORY",
                "details": [
                    "ProcDump toàn bộ process",
                    "Analyze với debugger hoặc strings",
                    "Tìm IOCs (IP, domain, files)",
                    "Extract malicious code nếu có thể"
                ],
                "warning": "Cần kinh nghiệm reverse engineering"
            },
            {
                "step": 3,
                "action": "TERMINATE VÀ CLEAN",
                "details": [
                    "Kill cả injector và injected process",
                    "Xóa malware executable",
                    "Remove persistence",
                    "Full system scan"
                ],
                "warning": "Khởi động lại may có thể giúp clear injection"
            }
        ],
        "prevention": [
            "Enable Windows Defender Exploit Protection",
            "DEP (Data Execution Prevention)",
            "ASLR (Address Space Layout Randomization)",
            "Application control (AppLocker)",
            "EDR with behavior monitoring"
        ]
    },

    "cryptominer": {
        "name": "Cryptocurrency Miner",
        "severity": "high",
        "category": "process",
        "description": "Malware đào cryptocurrency sử dụng CPU/GPU - làm chậm máy và tốn điện",
        "risks": [
            "CPU/GPU usage 100%",
            "Máy chạy chậm",
            "Quá nhiệt",
            "Tốn điện",
            "Giảm tuổi thọ hardware"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "XÁC ĐỊNH MINER PROCESS",
                "details": [
                    "Task Manager - sắp xếp theo CPU%",
                    "Tìm process với high CPU sustained",
                    "Ghi lại tên process và đường dẫn",
                    "Screenshot làm evidence"
                ],
                "warning": "Miner thường giả mạo tên system process"
            },
            {
                "step": 2,
                "action": "KILL PROCESS",
                "details": [
                    "Task Manager > End Task",
                    "Nếu không được, dùng Process Hacker",
                    "Nếu vẫn không được, reboot Safe Mode"
                ],
                "warning": "Miner có thể tự restart"
            },
            {
                "step": 3,
                "action": "XÓA MALWARE",
                "details": [
                    "Tìm file executable và xóa",
                    "Xóa persistence (startup, scheduled task)",
                    "Scan với Malwarebytes",
                    "Kiểm tra browser extensions"
                ],
                "warning": "Có thể có browser-based cryptojacking"
            }
        ],
        "prevention": [
            "Antivirus real-time protection",
            "Ad blocker (chặn cryptojacking scripts)",
            "NoScript/uBlock Origin",
            "Monitor CPU usage",
            "Application whitelisting"
        ]
    },

    "process_hollowing": {
        "name": "Process Hollowing",
        "severity": "critical",
        "category": "process",
        "description": "Malware tạo process hợp pháp rồi thay code bằng malicious code",
        "risks": [
            "Stealth execution",
            "Bypass whitelisting",
            "Evade detection",
            "Privilege escalation"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "PHÁT HIỆN HOLLOWED PROCESS",
                "details": [
                    "Process Explorer: xem Image path vs Memory path",
                    "Kiểm tra Verify Image Signature",
                    "Xem StartAddress của threads",
                    "Compare disk file với memory"
                ],
                "warning": "Cần tools chuyên dụng để phát hiện"
            },
            {
                "step": 2,
                "action": "DUMP VÀ PHÂN TÍCH",
                "details": [
                    "Dump memory của process",
                    "Analyze với PE tools",
                    "Extract malicious payload",
                    "Identify malware family"
                ],
                "warning": "Cần kiến thức reverse engineering"
            }
        ],
        "prevention": [
            "Behavioral detection (EDR)",
            "Monitor process creation",
            "Memory scanning",
            "Application control"
        ]
    },

    # ========== REGISTRY THREATS ==========
    "registry_persistence": {
        "name": "Registry Persistence Mechanism",
        "severity": "high",
        "category": "registry",
        "description": "Malware tạo registry keys để tự động chạy sau khi reboot",
        "risks": [
            "Malware tự động chạy mỗi lần boot",
            "Khó remove hoàn toàn",
            "Có thể recreate sau khi xóa",
            "Ẩn sâu trong registry"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "XÁC ĐỊNH REGISTRY KEYS",
                "details": [
                    "Dùng Autoruns xem tất cả",
                    "Ghi lại key path và values",
                    "Export registry keys làm backup",
                    "Screenshot tất cả"
                ],
                "warning": "Export trước khi sửa registry"
            },
            {
                "step": 2,
                "action": "VÔ HIỆU HÓA",
                "details": [
                    "Autoruns: Uncheck entries",
                    "Reboot và verify",
                    "Nếu OK, proceed to delete"
                ],
                "warning": "KHÔNG xóa keys system quan trọng"
            },
            {
                "step": 3,
                "action": "XÓA KEYS VÀ FILES",
                "details": [
                    "Delete registry keys",
                    "Xóa executables được referenced",
                    "Scan registry cho remnants",
                    "Full system scan"
                ],
                "warning": "Backup registry trước khi xóa"
            }
        ],
        "prevention": [
            "Registry monitoring",
            "Least privilege",
            "Application whitelisting",
            "Regular Autoruns scans"
        ]
    },

    "ifeo_hijack": {
        "name": "Image File Execution Options Hijacking",
        "severity": "critical",
        "category": "registry",
        "description": "Malware dùng IFEO Debugger để hijack process execution",
        "risks": [
            "Redirect process execution",
            "Disable security tools",
            "Persistent access",
            "Anti-forensics"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "KIỂM TRA IFEO KEYS",
                "details": [
                    "Registry: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
                    "Tìm các entries có Debugger value",
                    "Ghi lại target và debugger path",
                    "Kiểm tra legitimacy"
                ],
                "warning": "Một số IFEO hợp lệ (Visual Studio debugger)"
            },
            {
                "step": 2,
                "action": "XÓA MALICIOUS IFEO",
                "details": [
                    "Delete Debugger value",
                    "Hoặc delete entire IFEO key",
                    "Test target application",
                    "Scan system"
                ],
                "warning": "Verify target app hoạt động bình thường"
            }
        ],
        "prevention": [
            "Monitor IFEO changes",
            "Registry auditing",
            "Least privilege",
            "EDR detection rules"
        ]
    },

    # ========== DISK THREATS ==========
    "ransomware_detected": {
        "name": "RANSOMWARE INFECTION",
        "severity": "critical",
        "category": "disk",
        "description": "PHÁT HIỆN DẤU HIỆU RANSOMWARE - Files bị mã hóa hoặc ransom notes",
        "risks": [
            "TẤT CẢ FILES BỊ MÃ HÓA",
            "MẤT DỮ LIỆU VĨNH VIỄN",
            "Yêu cầu tiền chuộc",
            "Lan sang các máy khác trong mạng",
            "Lateral movement"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "NGẮT MẠNG NGAY - TUYỆT ĐỐI",
                "details": [
                    "RÚT DÂY MẠNG NGAY LẬP TỨC",
                    "Tắt WiFi",
                    "Ngắt kết nối mọi USB drives",
                    "KHÔNG TẮT MÁY (mất RAM artifacts)"
                ],
                "warning": "MỖI GIÂY = THÊM FILES BỊ MÃ HÓA"
            },
            {
                "step": 2,
                "action": "ĐÁNH GIÁ THIỆT HẠI",
                "details": [
                    "Đếm số files bị encrypted",
                    "Đọc ransom note",
                    "Identify ransomware variant",
                    "Kiểm tra backup còn nguyên không",
                    "List critical files bị ảnh hưởng"
                ],
                "warning": "KHÔNG thanh toán tiền chuộc"
            },
            {
                "step": 3,
                "action": "TÌM DECRYPTOR (NẾU CÓ)",
                "details": [
                    "NoMoreRansom.org - tìm decryptor",
                    "Google ransomware variant name",
                    "Emsisoft, Kaspersky free decryptors",
                    "ID Ransomware - identify variant"
                ],
                "warning": "Chỉ dùng decryptor từ nguồn tin cậy"
            },
            {
                "step": 4,
                "action": "KHÔI PHỤC TỪ BACKUP",
                "details": [
                    "Kiểm tra backup integrity",
                    "Format ổ đĩa bị nhiễm",
                    "Reinstall OS",
                    "Restore từ clean backup",
                    "Scan backup trước khi restore"
                ],
                "warning": "Đảm bảo backup không bị nhiễm"
            },
            {
                "step": 5,
                "action": "BÁO CÁO VÀ ĐIỀU TRA",
                "details": [
                    "Báo cảnh sát (nếu cần)",
                    "Thông báo IT/Security team",
                    "Incident response",
                    "Root cause analysis",
                    "Improve defenses"
                ],
                "warning": "Document mọi thứ cho insurance claim"
            }
        ],
        "prevention": [
            "BACKUP 3-2-1 (3 copies, 2 media, 1 offsite)",
            "Offline/immutable backups",
            "EDR/XDR with ransomware detection",
            "Email filtering",
            "Patch management",
            "Least privilege",
            "Network segmentation",
            "User training",
            "Disable RDP hoặc bảo vệ chặt chẽ",
            "Application whitelisting"
        ]
    },

    "ads_malware": {
        "name": "Malware ẩn trong Alternate Data Stream",
        "severity": "high",
        "category": "disk",
        "description": "Malware ẩn trong ADS của file bình thường - không hiển thị trong Explorer",
        "risks": [
            "Ẩn hoàn toàn khỏi user",
            "Bypass antivirus",
            "Persistent storage",
            "Hide configuration/data"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "XÁC ĐỊNH ADS",
                "details": [
                    "Streams tool để list ADS",
                    "Ghi lại file:stream names",
                    "Kiểm tra stream size",
                    "Identify suspicious streams"
                ],
                "warning": "Zone.Identifier là bình thường"
            },
            {
                "step": 2,
                "action": "PHÂN TÍCH STREAM CONTENT",
                "details": [
                    "notepad file:stream để đọc",
                    "Nếu binary, extract và scan",
                    "Upload lên VirusTotal",
                    "Analyze với strings tool"
                ],
                "warning": "KHÔNG execute code từ ADS"
            },
            {
                "step": 3,
                "action": "XÓA MALICIOUS ADS",
                "details": [
                    "streams -d file để xóa ADS",
                    "Hoặc copy file sang FAT32 (auto remove)",
                    "Scan lại với streams",
                    "Verify file bình thường"
                ],
                "warning": "Backup file trước khi xóa ADS"
            }
        ],
        "prevention": [
            "Regular ADS scanning",
            "Antivirus with ADS support",
            "Monitor file system",
            "User education"
        ]
    },

    "mass_file_modification": {
        "name": "Mass File Modification",
        "severity": "critical",
        "category": "disk",
        "description": "Hàng trăm/nghìn files được modify cùng lúc - dấu hiệu ransomware đang encrypt",
        "risks": [
            "Ransomware đang hoạt động",
            "Data loss imminent",
            "Files đang bị encrypted",
            "Cần hành động NGAY"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "TẮT MÁY NGAY (NẾU CẦN)",
                "details": [
                    "Nếu thấy files đang thay đổi realtime",
                    "Hold power button 10 seconds",
                    "Boot vào Safe Mode hoặc Linux",
                    "Mount disk read-only"
                ],
                "warning": "Extreme measure - chỉ khi thấy encryption đang xảy ra"
            },
            {
                "step": 2,
                "action": "XÁC ĐỊNH PROCESS GÂY RA",
                "details": [
                    "Task Manager - sort by Disk%",
                    "Process Explorer - xem file handles",
                    "Identify malicious process",
                    "Kill process NGAY"
                ],
                "warning": "Mỗi giây trì hoãn = thêm files mất"
            },
            {
                "step": 3,
                "action": "FOLLOW RANSOMWARE PROCEDURES",
                "details": [
                    "Xem hướng dẫn ransomware_detected",
                    "Disconnect network",
                    "Find decryptor",
                    "Restore from backup"
                ],
                "warning": "Treat như ransomware cho đến khi chứng minh ngược lại"
            }
        ],
        "prevention": [
            "Ransomware protection (Windows Defender)",
            "Controlled Folder Access",
            "Real-time backup",
            "File system monitoring",
            "EDR with rollback capability"
        ]
    },

    # ========== ADVANCED THREATS ==========
    "rootkit_detected": {
        "name": "Rootkit Detection",
        "severity": "critical",
        "category": "advanced",
        "description": "Rootkit kernel-mode hoặc user-mode đang ẩn malware khỏi detection",
        "risks": [
            "Hide processes, files, registry",
            "Kernel-level access",
            "Extremely difficult to remove",
            "May require format"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "XÁC NHẬN ROOTKIT",
                "details": [
                    "GMER - rootkit detector",
                    "TDSSKiller - Kaspersky",
                    "RootkitRevealer - Sysinternals",
                    "Compare API results vs raw scan"
                ],
                "warning": "Rootkit detection khó - có thể false positive"
            },
            {
                "step": 2,
                "action": "OFFLINE REMOVAL",
                "details": [
                    "Boot từ clean USB/CD",
                    "Scan với offline antivirus",
                    "Remove rootkit files",
                    "Fix MBR/bootsector nếu cần"
                ],
                "warning": "Kernel rootkit cực kỳ khó remove"
            },
            {
                "step": 3,
                "action": "FORMAT VÀ REINSTALL (KHUYẾN NGHỊ)",
                "details": [
                    "Backup dữ liệu (scan trước)",
                    "Format ổ đĩa hoàn toàn",
                    "Reinstall OS từ đầu",
                    "Restore data từ clean backup"
                ],
                "warning": "Đây là cách chắc chắn nhất"
            }
        ],
        "prevention": [
            "Kernel Patch Protection",
            "Secure Boot",
            "Driver signature enforcement",
            "Regular system integrity checks",
            "EDR with kernel monitoring"
        ]
    },

    "fileless_malware": {
        "name": "Fileless Malware / Living off the Land",
        "severity": "critical",
        "category": "advanced",
        "description": "Malware chạy trong memory, không có file trên disk - cực kỳ khó phát hiện",
        "risks": [
            "No file signatures to detect",
            "Lives in memory/registry",
            "Uses legitimate tools (PowerShell, WMI)",
            "Evades traditional AV"
        ],
        "remediation": [
            {
                "step": 1,
                "action": "PHÁT HIỆN VIA BEHAVIOR",
                "details": [
                    "Monitor PowerShell/WMI/WScript execution",
                    "Check for encoded commands",
                    "Memory forensics",
                    "Network traffic analysis"
                ],
                "warning": "Cần EDR/behavior-based detection"
            },
            {
                "step": 2,
                "action": "MEMORY ANALYSIS",
                "details": [
                    "Dump RAM với memory imaging tool",
                    "Analyze với Volatility Framework",
                    "Look for injected code",
                    "Extract IOCs"
                ],
                "warning": "Cần chuyên gia forensics"
            },
            {
                "step": 3,
                "action": "REBOOT VÀ HARDEN",
                "details": [
                    "Reboot để clear memory",
                    "Disable PowerShell/WScript nếu không cần",
                    "Enable script block logging",
                    "Deploy EDR",
                    "Application control"
                ],
                "warning": "Có thể tái nhiễm nếu không fix root cause"
            }
        ],
        "prevention": [
            "PowerShell logging và monitoring",
            "Constrained Language Mode",
            "AppLocker/WDAC",
            "EDR with memory scanning",
            "Behavior-based detection",
            "Least privilege"
        ]
    }
}


def get_threat_by_category(category: str) -> Dict:
    """Lấy tất cả threats theo category"""
    return {k: v for k, v in ADVANCED_THREATS.items() if v.get("category") == category}


def get_critical_threats() -> Dict:
    """Lấy tất cả threats critical"""
    return {k: v for k, v in ADVANCED_THREATS.items() if v.get("severity") == "critical"}


if __name__ == "__main__":
    print("=== ADVANCED THREAT DATABASE ===")
    print(f"Total threats: {len(ADVANCED_THREATS)}")
    print(f"\nCritical: {len(get_critical_threats())}")
    print(f"Network: {len(get_threat_by_category('network'))}")
    print(f"Process: {len(get_threat_by_category('process'))}")
    print(f"Registry: {len(get_threat_by_category('registry'))}")
    print(f"Disk: {len(get_threat_by_category('disk'))}")
    print(f"Advanced: {len(get_threat_by_category('advanced'))}")
