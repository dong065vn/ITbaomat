"""
Module phân tích mối đe dọa và đánh giá rủi ro
Cung cấp hướng dẫn xử lý chi tiết cho từng loại mối đe dọa
"""

import json
from typing import Dict, List, Tuple
from datetime import datetime
import re


class ThreatAnalyzer:
    def __init__(self, config_path: str = "sysinternals_config.json"):
        """
        Khởi tạo Threat Analyzer

        Args:
            config_path: Đường dẫn đến file cấu hình
        """
        self.config_path = config_path
        self.config = self.load_config()
        self.threat_database = self.load_threat_database()

    def load_config(self) -> Dict:
        """Load cấu hình từ file JSON"""
        try:
            with open(self.config_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"[ERROR] Không thể load config: {e}")
            return {}

    def load_threat_database(self) -> Dict:
        """
        Load database các mối đe dọa và cách xử lý

        Returns:
            Dictionary chứa thông tin về các mối đe dọa
        """
        return {
            "unsigned_autorun": {
                "name": "Chương trình tự khởi động không có chữ ký",
                "severity": "high",
                "description": "Phần mềm tự khởi động mà không có chữ ký số hợp lệ có thể là malware",
                "risks": [
                    "Có thể là malware, trojan, hoặc backdoor",
                    "Tự động chạy mỗi khi khởi động máy",
                    "Có thể đánh cắp dữ liệu hoặc kiểm soát hệ thống",
                    "Khó phát hiện bằng mắt thường"
                ],
                "remediation": [
                    {
                        "step": 1,
                        "action": "XÁC ĐỊNH NGUỒN GỐC",
                        "details": [
                            "Kiểm tra tên file và đường dẫn",
                            "Google tên file để xác định có phải malware không",
                            "Kiểm tra MD5/SHA256 trên VirusTotal.com"
                        ],
                        "warning": "KHÔNG chạy file nếu không chắc chắn an toàn"
                    },
                    {
                        "step": 2,
                        "action": "VÔ HIỆU HÓA TẠM THỜI",
                        "details": [
                            "Mở Autoruns từ SysinternalsSuite",
                            "Tìm entry đáng ngờ",
                            "Bỏ tick để vô hiệu hóa (CHƯA XÓA)",
                            "Khởi động lại và kiểm tra hệ thống"
                        ],
                        "warning": "Lưu bản sao cấu hình trước khi thay đổi"
                    },
                    {
                        "step": 3,
                        "action": "QUÉT ANTIVIRUS",
                        "details": [
                            "Cập nhật antivirus lên phiên bản mới nhất",
                            "Quét full system",
                            "Sử dụng thêm Malwarebytes hoặc HitmanPro",
                            "Quét với nhiều công cụ khác nhau"
                        ],
                        "warning": "Có thể cần vào Safe Mode để quét"
                    },
                    {
                        "step": 4,
                        "action": "XÓA VÀ DỌN DẸP",
                        "details": [
                            "Nếu xác định là malware, xóa file gốc",
                            "Xóa registry entry (dùng Autoruns)",
                            "Kiểm tra các scheduled tasks liên quan",
                            "Xóa các file tạm và remnants"
                        ],
                        "warning": "Backup dữ liệu quan trọng trước khi xóa"
                    },
                    {
                        "step": 5,
                        "action": "GIÁM SÁT",
                        "details": [
                            "Theo dõi hệ thống 1-2 tuần",
                            "Chạy lại scan định kỳ",
                            "Kiểm tra Task Manager có process lạ không",
                            "Kiểm tra network traffic bất thường"
                        ],
                        "warning": "Malware có thể tái xuất hiện"
                    }
                ],
                "prevention": [
                    "Chỉ cài đặt phần mềm từ nguồn tin cậy",
                    "Luôn kiểm tra chữ ký số trước khi cài",
                    "Sử dụng antivirus real-time protection",
                    "Cập nhật Windows và phần mềm thường xuyên",
                    "Không click vào link hoặc file đính kèm lạ"
                ]
            },
            "suspicious_dll": {
                "name": "DLL đáng ngờ được load",
                "severity": "high",
                "description": "DLL injection hoặc DLL hijacking có thể được sử dụng để inject code độc",
                "risks": [
                    "Code injection vào process hợp pháp",
                    "Bypass antivirus detection",
                    "Đánh cắp credentials hoặc dữ liệu",
                    "Keylogging, screen capturing",
                    "Privilege escalation"
                ],
                "remediation": [
                    {
                        "step": 1,
                        "action": "PHÂN TÍCH DLL",
                        "details": [
                            "Xác định process nào đang load DLL",
                            "Kiểm tra đường dẫn DLL có hợp lệ không",
                            "Dùng sigcheck để kiểm tra chữ ký của DLL",
                            "Upload lên VirusTotal để phân tích"
                        ],
                        "warning": "KHÔNG copy DLL đến máy khác để test"
                    },
                    {
                        "step": 2,
                        "action": "XÁC ĐỊNH LOẠI ATTACK",
                        "details": [
                            "DLL Injection: DLL trong temp folder, tên random",
                            "DLL Hijacking: DLL trong folder của ứng dụng, tên giống DLL hệ thống",
                            "Side-loading: DLL cùng tên với DLL hợp pháp nhưng khác folder"
                        ],
                        "warning": "Mỗi loại có cách xử lý khác nhau"
                    },
                    {
                        "step": 3,
                        "action": "KILL PROCESS",
                        "details": [
                            "Dùng Process Explorer hoặc Task Manager",
                            "Kill process đang load DLL độc",
                            "Nếu không kill được, dùng Process Hacker",
                            "Cuối cùng có thể cần Safe Mode"
                        ],
                        "warning": "Một số malware có process protection"
                    },
                    {
                        "step": 4,
                        "action": "XÓA DLL VÀ NGUỒN",
                        "details": [
                            "Xóa file DLL độc hại",
                            "Tìm và xóa file dropper/injector",
                            "Kiểm tra startup locations",
                            "Quét registry để tìm references"
                        ],
                        "warning": "DLL có thể được recreate bởi dropper"
                    },
                    {
                        "step": 5,
                        "action": "KHÔI PHỤC VÀ BẢO VỆ",
                        "details": [
                            "Restore DLL hệ thống nếu bị thay thế",
                            "Sử dụng sfc /scannow để sửa file hệ thống",
                            "Enable Windows Defender Exploit Protection",
                            "Cân nhắc sử dụng AppLocker hoặc WDAC"
                        ],
                        "warning": "Backup trước khi restore"
                    }
                ],
                "prevention": [
                    "Enable Windows Defender Attack Surface Reduction",
                    "Sử dụng application whitelisting",
                    "Giữ phần mềm được update",
                    "Không chạy ứng dụng với quyền admin không cần thiết",
                    "Sử dụng EDR solution cho doanh nghiệp"
                ]
            },
            "alternate_data_stream": {
                "name": "Alternate Data Streams (ADS)",
                "severity": "medium",
                "description": "ADS có thể được sử dụng để ẩn malware hoặc dữ liệu",
                "risks": [
                    "Ẩn malware trong file bình thường",
                    "Bypass antivirus scanning",
                    "Lưu trữ dữ liệu đánh cắp",
                    "Ẩn configuration của malware",
                    "Không hiển thị trong Explorer"
                ],
                "remediation": [
                    {
                        "step": 1,
                        "action": "PHÂN LOẠI ADS",
                        "details": [
                            "Zone.Identifier: Bình thường (đánh dấu file download)",
                            "Tên lạ hoặc có .exe, .dll: Đáng ngờ cao",
                            "Size lớn: Có thể chứa malware",
                            "Kiểm tra nội dung với 'more < file:stream'"
                        ],
                        "warning": "Zone.Identifier là bình thường, KHÔNG xóa lung tung"
                    },
                    {
                        "step": 2,
                        "action": "PHÂN TÍCH NỘI DUNG",
                        "details": [
                            "Dùng streams64.exe -s để xem chi tiết",
                            "Dùng notepad để đọc: notepad file:stream",
                            "Nếu là binary, extract và scan antivirus",
                            "Kiểm tra có phải script (VBS, PS1, JS) không"
                        ],
                        "warning": "KHÔNG chạy executable từ ADS"
                    },
                    {
                        "step": 3,
                        "action": "XÓA ADS ĐÁNG NGỜ",
                        "details": [
                            "Dùng streams64.exe -d để xóa",
                            "Hoặc copy file sang FAT32 (tự động xóa ADS)",
                            "Hoặc dùng PowerShell: Remove-Item -Stream",
                            "Verify sau khi xóa"
                        ],
                        "warning": "Backup file trước khi xóa ADS"
                    },
                    {
                        "step": 4,
                        "action": "TÌM NGUỒN GỐC",
                        "details": [
                            "ADS thường được tạo bởi malware hoặc user",
                            "Kiểm tra file creation time",
                            "Tìm malware đã tạo ADS",
                            "Quét full system với antivirus"
                        ],
                        "warning": "Nếu không tìm ra nguồn, malware vẫn còn"
                    }
                ],
                "prevention": [
                    "Quét định kỳ với Streams",
                    "Sử dụng antivirus hỗ trợ ADS scanning",
                    "Giáo dục user về rủi ro của file download",
                    "Giám sát file system changes",
                    "Cân nhắc disable ADS nếu không cần (hiếm)"
                ]
            },
            "suspicious_network": {
                "name": "Kết nối mạng đáng ngờ",
                "severity": "critical",
                "description": "Kết nối đến địa chỉ IP/domain đáng ngờ có thể là C&C server",
                "risks": [
                    "Data exfiltration (đánh cắp dữ liệu)",
                    "Nhận lệnh từ hacker (C&C)",
                    "Download malware bổ sung",
                    "DDoS participation",
                    "Lateral movement trong mạng"
                ],
                "remediation": [
                    {
                        "step": 1,
                        "action": "NGẮT KẾT NỐI NGAY",
                        "details": [
                            "Ngắt Internet/mạng ngay lập tức",
                            "Dùng firewall block IP đáng ngờ",
                            "Kill process đang tạo connection",
                            "Cô lập máy khỏi mạng nội bộ"
                        ],
                        "warning": "HÀNH ĐỘNG NGAY - Mỗi giây trì hoãn = dữ liệu bị đánh cắp"
                    },
                    {
                        "step": 2,
                        "action": "XÁC ĐỊNH PROCESS",
                        "details": [
                            "Dùng TCPView để xem process nào tạo connection",
                            "Dùng Process Explorer để xem chi tiết process",
                            "Xác định đường dẫn executable",
                            "Kiểm tra command line arguments"
                        ],
                        "warning": "Process có thể ngụy trang tên giống hệ thống"
                    },
                    {
                        "step": 3,
                        "action": "PHÂN TÍCH IP/DOMAIN",
                        "details": [
                            "Tra IP trên AbuseIPDB.com",
                            "Tra domain trên VirusTotal, URLhaus",
                            "Kiểm tra WHOIS information",
                            "Xem có phải Tor, VPN, proxy không"
                        ],
                        "warning": "Ghi lại TẤT CẢ thông tin để điều tra"
                    },
                    {
                        "step": 4,
                        "action": "DỌN DẸP MALWARE",
                        "details": [
                            "Kill process độc hại",
                            "Xóa file executable",
                            "Xóa persistence mechanisms",
                            "Quét full system với nhiều antivirus",
                            "Kiểm tra scheduled tasks, services"
                        ],
                        "warning": "Có thể cần format lại nếu nhiễm nặng"
                    },
                    {
                        "step": 5,
                        "action": "ĐIỀU TRA SAU SỰ CỐ",
                        "details": [
                            "Kiểm tra log file để xem dữ liệu gì bị đánh cắp",
                            "Đổi TẤT CẢ mật khẩu",
                            "Enable 2FA cho tất cả tài khoản",
                            "Thông báo cho IT/security team",
                            "Giám sát giao dịch tài chính"
                        ],
                        "warning": "GIẢ ĐỊNH dữ liệu đã bị đánh cắp"
                    }
                ],
                "prevention": [
                    "Sử dụng firewall với whitelist approach",
                    "Deploy IDS/IPS",
                    "Giám sát network traffic liên tục",
                    "Sử dụng DNS filtering (Quad9, Cloudflare for Families)",
                    "Segment network để giảm lateral movement",
                    "Training nhân viên về phishing và social engineering"
                ]
            },
            "weak_permissions": {
                "name": "Quyền truy cập yếu",
                "severity": "medium",
                "description": "File/folder có quyền Everyone hoặc Users có thể bị lợi dụng",
                "risks": [
                    "Privilege escalation",
                    "Service hijacking",
                    "DLL hijacking",
                    "File tampering",
                    "Unauthorized modification"
                ],
                "remediation": [
                    {
                        "step": 1,
                        "action": "ĐÁNH GIÁ RỦI RO",
                        "details": [
                            "Xác định file/folder nào có weak permissions",
                            "Đánh giá tầm quan trọng của resource",
                            "Kiểm tra xem có bị exploit chưa",
                            "Ưu tiên xử lý theo độ nguy hiểm"
                        ],
                        "warning": "Không sửa permission của system files tùy tiện"
                    },
                    {
                        "step": 2,
                        "action": "SỬA PERMISSIONS",
                        "details": [
                            "Click phải > Properties > Security",
                            "Xóa Everyone, Users nếu không cần",
                            "Chỉ cho phép Administrators và SYSTEM",
                            "Apply principle of least privilege",
                            "Test sau khi sửa"
                        ],
                        "warning": "Backup ACL trước khi thay đổi"
                    },
                    {
                        "step": 3,
                        "action": "AUDIT",
                        "details": [
                            "Enable auditing cho các thay đổi",
                            "Giám sát access attempts",
                            "Review audit logs định kỳ",
                            "Alert cho unauthorized access"
                        ],
                        "warning": "Audit log có thể rất lớn"
                    }
                ],
                "prevention": [
                    "Apply least privilege principle",
                    "Regular permission audits",
                    "Sử dụng Group Policy để enforce permissions",
                    "Training về security best practices",
                    "Automated permission scanning"
                ]
            },
            "credential_exposure": {
                "name": "Lộ credentials trong memory",
                "severity": "critical",
                "description": "Mật khẩu hoặc token có thể bị dump từ memory",
                "risks": [
                    "Account compromise",
                    "Lateral movement",
                    "Data breach",
                    "Identity theft",
                    "Long-term persistence"
                ],
                "remediation": [
                    {
                        "step": 1,
                        "action": "ĐỔI MẬT KHẨU NGAY",
                        "details": [
                            "Đổi mật khẩu TẤT CẢ tài khoản liên quan",
                            "Revoke tất cả access tokens",
                            "Invalidate sessions hiện tại",
                            "Enable 2FA nếu chưa có"
                        ],
                        "warning": "HÀNH ĐỘNG NGAY - Credentials có thể đang bị sử dụng"
                    },
                    {
                        "step": 2,
                        "action": "TÌM VÀ XÓA MALWARE",
                        "details": [
                            "Scan với antivirus",
                            "Tìm credential dumping tools (Mimikatz, etc.)",
                            "Kiểm tra process memory dumps",
                            "Xóa tất cả artifacts"
                        ],
                        "warning": "Attacker có thể đã pivot sang máy khác"
                    },
                    {
                        "step": 3,
                        "action": "ĐIỀU TRA",
                        "details": [
                            "Review security logs",
                            "Kiểm tra login attempts",
                            "Tìm unauthorized access",
                            "Xác định scope của breach"
                        ],
                        "warning": "Thông báo cho security team và management"
                    }
                ],
                "prevention": [
                    "Enable Credential Guard (Windows 10+)",
                    "Disable WDigest",
                    "Use Protected Process Light",
                    "Implement LAPS cho local admin passwords",
                    "Regular credential rotation",
                    "Monitor for Mimikatz và credential dumping tools"
                ]
            }
        }

    def analyze_findings(self, scan_results: Dict) -> Dict:
        """
        Phân tích kết quả quét và đưa ra đánh giá mối đe dọa

        Args:
            scan_results: Kết quả từ SecurityScanner

        Returns:
            Dictionary chứa phân tích chi tiết
        """
        analysis = {
            "timestamp": datetime.now().isoformat(),
            "overall_risk": "unknown",
            "threat_count": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "threats": [],
            "recommendations": [],
            "immediate_actions": []
        }

        # Phân tích từng tool result
        for tool_name, result in scan_results.items():
            if not result.get("success"):
                continue

            findings = result.get("findings", [])

            # Phân tích Autoruns
            if "autoruns" in tool_name:
                for finding in findings:
                    threat = {
                        "type": "unsigned_autorun",
                        "source_tool": tool_name,
                        "severity": "high",
                        "title": f"Chương trình tự khởi động đáng ngờ: {finding.get('entry', 'Unknown')}",
                        "details": finding,
                        "threat_info": self.threat_database.get("unsigned_autorun", {})
                    }
                    analysis["threats"].append(threat)
                    analysis["threat_count"]["high"] += 1

            # Phân tích Sigcheck
            elif "sigcheck" in tool_name:
                unsigned_count = result.get("unsigned_count", 0)
                if unsigned_count > 0:
                    threat = {
                        "type": "unsigned_files",
                        "source_tool": tool_name,
                        "severity": "high",
                        "title": f"Phát hiện {unsigned_count} file không có chữ ký số",
                        "details": result,
                        "threat_info": self.threat_database.get("unsigned_autorun", {})
                    }
                    analysis["threats"].append(threat)
                    analysis["threat_count"]["high"] += unsigned_count

            # Phân tích ListDLLs
            elif "listdlls" in tool_name:
                for finding in findings:
                    suspicious_dlls = finding.get("suspicious_dlls", [])
                    if suspicious_dlls:
                        threat = {
                            "type": "suspicious_dll",
                            "source_tool": tool_name,
                            "severity": "high",
                            "title": f"DLL đáng ngờ trong process: {finding.get('process_info', 'Unknown')}",
                            "details": finding,
                            "threat_info": self.threat_database.get("suspicious_dll", {})
                        }
                        analysis["threats"].append(threat)
                        analysis["threat_count"]["high"] += len(suspicious_dlls)

            # Phân tích Streams
            elif "streams" in tool_name:
                for finding in findings:
                    if finding.get("severity") == "high":
                        threat = {
                            "type": "alternate_data_stream",
                            "source_tool": tool_name,
                            "severity": "medium",
                            "title": f"ADS đáng ngờ: {finding.get('file', 'Unknown')}",
                            "details": finding,
                            "threat_info": self.threat_database.get("alternate_data_stream", {})
                        }
                        analysis["threats"].append(threat)
                        analysis["threat_count"]["medium"] += 1

        # Đánh giá risk tổng thể
        if analysis["threat_count"]["critical"] > 0:
            analysis["overall_risk"] = "critical"
            analysis["immediate_actions"].append({
                "priority": 1,
                "action": "NGẮT KẾT NỐI MẠNG NGAY",
                "reason": "Phát hiện mối đe dọa nghiêm trọng"
            })
        elif analysis["threat_count"]["high"] > 5:
            analysis["overall_risk"] = "high"
            analysis["immediate_actions"].append({
                "priority": 1,
                "action": "QUÉT FULL ANTIVIRUS",
                "reason": f"Phát hiện {analysis['threat_count']['high']} mối đe dọa mức cao"
            })
        elif analysis["threat_count"]["high"] > 0:
            analysis["overall_risk"] = "medium"
            analysis["immediate_actions"].append({
                "priority": 2,
                "action": "Kiểm tra và xác minh các findings",
                "reason": "Phát hiện một số mối đe dọa cần xác minh"
            })
        else:
            analysis["overall_risk"] = "low"

        # Recommendations chung
        analysis["recommendations"] = [
            "Cập nhật Windows và tất cả phần mềm lên phiên bản mới nhất",
            "Sử dụng antivirus và giữ definitions được cập nhật",
            "Enable Windows Defender hoặc antivirus real-time protection",
            "Không cài đặt phần mềm từ nguồn không tin cậy",
            "Backup dữ liệu quan trọng thường xuyên",
            "Sử dụng mật khẩu mạnh và enable 2FA",
            "Quét hệ thống định kỳ với Sysinternals tools"
        ]

        return analysis

    def get_remediation_guide(self, threat_type: str) -> Dict:
        """
        Lấy hướng dẫn xử lý chi tiết cho loại mối đe dọa

        Args:
            threat_type: Loại mối đe dọa

        Returns:
            Dictionary chứa hướng dẫn xử lý
        """
        return self.threat_database.get(threat_type, {
            "name": "Unknown Threat",
            "severity": "unknown",
            "description": "Không có thông tin về loại mối đe dọa này",
            "risks": [],
            "remediation": [],
            "prevention": []
        })

    def generate_action_plan(self, analysis: Dict) -> List[Dict]:
        """
        Tạo kế hoạch hành động dựa trên phân tích

        Args:
            analysis: Kết quả phân tích từ analyze_findings

        Returns:
            List các actions cần thực hiện, sắp xếp theo ưu tiên
        """
        action_plan = []

        # Actions từ immediate actions
        for action in analysis.get("immediate_actions", []):
            action_plan.append(action)

        # Actions từ từng threat
        for threat in analysis.get("threats", []):
            threat_info = threat.get("threat_info", {})
            remediation_steps = threat_info.get("remediation", [])

            for step in remediation_steps:
                action_plan.append({
                    "priority": 2 if threat.get("severity") == "high" else 3,
                    "threat_type": threat.get("type"),
                    "threat_title": threat.get("title"),
                    "action": step.get("action"),
                    "details": step.get("details", []),
                    "warning": step.get("warning", "")
                })

        # Sắp xếp theo priority
        action_plan.sort(key=lambda x: x.get("priority", 999))

        return action_plan

    def export_report(self, analysis: Dict, output_file: str = "threat_report.json"):
        """
        Export báo cáo ra file

        Args:
            analysis: Kết quả phân tích
            output_file: Tên file output
        """
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(analysis, f, indent=2, ensure_ascii=False)
            print(f"[SUCCESS] Đã export báo cáo ra {output_file}")
        except Exception as e:
            print(f"[ERROR] Không thể export báo cáo: {e}")


if __name__ == "__main__":
    # Test
    analyzer = ThreatAnalyzer()

    # Test với dữ liệu giả
    test_results = {
        "autoruns": {
            "success": True,
            "findings": [
                {
                    "entry": "SuspiciousApp",
                    "location": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "image_path": "C:\\Users\\Public\\temp\\malware.exe",
                    "publisher": "(Not verified)",
                    "reasons": ["Không có chữ ký số hợp lệ", "Đường dẫn đáng ngờ"]
                }
            ]
        }
    }

    analysis = analyzer.analyze_findings(test_results)
    print(json.dumps(analysis, indent=2, ensure_ascii=False))
