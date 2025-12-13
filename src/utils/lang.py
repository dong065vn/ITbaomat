"""
Vietnamese Language Pack - Gói ngôn ngữ Tiếng Việt
"""

# UI Labels - Nhãn giao diện
UI = {
    # Main Window
    "app_title": "🛡️ TRÌNH QUÉT BẢO MẬT SYSINTERNALS v3.0",
    "app_subtitle": "Phát hiện mối đe dọa nâng cao • Mạng • Tiến trình • Registry • Ổ đĩa • Quét virus",
    
    # Header
    "header_title": "🛡️ TRÌNH QUÉT BẢO MẬT SYSINTERNALS v3.0",
    
    # Sidebar - Scan Mode
    "scan_mode": "⚡ Chế độ quét",
    "quick_scan": "⚡ Quét nhanh (2-5 phút)",
    "full_scan": "🔍 Quét đầy đủ (10-30 phút)",
    "deep_scan": "🔬 Quét sâu (30-60 phút)",
    "custom_scan": "⚙️ Quét tùy chỉnh",
    
    # Sidebar - Modules
    "modules": "📦 Các module",
    "network_analysis": "🌐 Phân tích mạng",
    "process_analysis": "⚙️ Phân tích tiến trình",
    "registry_analysis": "📝 Phân tích Registry",
    "disk_analysis": "💾 Phân tích ổ đĩa",
    "virus_scanner": "🦠 Quét virus",
    
    # Sidebar - Target
    "target_path": "📂 Đường dẫn mục tiêu",
    "browse": "Duyệt...",
    "empty_scan_system": "(Để trống = quét hệ thống)",
    
    # Sidebar - Controls
    "controls": "🎮 Điều khiển",
    "start_scan": "🔍 BẮT ĐẦU QUÉT",
    "stop": "⏹️ Dừng",
    "html_report": "📄 Báo cáo HTML",
    "text_report": "📝 Báo cáo Text",
    
    # Sidebar - Status
    "status": "ℹ️ Trạng thái",
    "admin": "✅ Quyền Admin",
    "no_admin": "⚠️ Không có quyền Admin",
    "sysinternals_ready": "✅ Sysinternals sẵn sàng",
    "version_info": "✅ v3.0 Đã tái cấu trúc",
    "new_features": "\n🆕 Tính năng v3.0:\n• Kiến trúc module\n• Xử lý lỗi tốt hơn\n• Hiệu suất cải thiện\n• Code sạch hơn",
    
    # Status Bar
    "ready": "Sẵn sàng - v3.0 Đã tái cấu trúc",
    "scanning": "Đang quét {module}... ({current}/{total})",
    "scan_completed": "Quét hoàn tất!",
    "scan_stopped": "Quét đã dừng bởi người dùng",
    
    # Tab Names
    "tab_log": "📋 Nhật ký quét",
    "tab_summary": "📊 Tổng quan",
    "tab_network": "🌐 Mạng",
    "tab_process": "⚙️ Tiến trình",
    "tab_registry": "📝 Registry",
    "tab_disk": "💾 Ổ đĩa",
    "tab_threats": "⚠️ Mối đe dọa",
    "tab_virus": "🦠 Quét virus",
    "tab_quarantine": "🔒 Cách ly",
}

# Messages - Thông báo
MSG = {
    # Admin Warning
    "admin_warning_title": "Cảnh báo - Không có quyền Admin",
    "admin_warning": (
        "⚠️ KHÔNG CHẠY VỚI QUYỀN ADMINISTRATOR!\n\n"
        "Một số tính năng sẽ bị giới hạn:\n"
        "• Phân tích mạng (giới hạn)\n"
        "• Dump bộ nhớ tiến trình\n"
        "• Quét Registry sâu\n"
        "• Phân tích dịch vụ\n\n"
        "KHUYẾN NGHỊ: Chạy với quyền Administrator!"
    ),
    
    # Scan Messages
    "scan_already_running": "Quét đang chạy!",
    "scan_starting": "🛡️ Đang khởi động Trình quét bảo mật Sysinternals v3.0...",
    "scan_mode_label": "Chế độ: {mode}",
    "scan_target_label": "Mục tiêu: {target}",
    "scan_completed": "✅ QUÉT HOÀN TẤT!",
    "scan_error": "❌ LỖI: {error}",
    "scan_stopped_by_user": "⏹️ Quét đã dừng bởi người dùng",
    
    # Report Messages
    "no_results": "Không có kết quả quét để báo cáo",
    "report_saved": "Báo cáo đã lưu tại:\n{path}",
    "report_open_browser": "Báo cáo đã lưu tại:\n{path}\n\nMở trong trình duyệt?",
    "report_error": "Không thể tạo báo cáo:\n{error}",
    
    # Completion Dialog
    "scan_complete_title": "Quét hoàn tất",
    "scan_complete_threats": "Quét hoàn tất - Phát hiện mối đe dọa!",
    "scan_complete_msg": (
        "Quét hoàn tất!\n\n"
        "Mức độ rủi ro: {risk}\n\n"
        "Mối đe dọa phát hiện:\n"
        "  Nghiêm trọng: {critical}\n"
        "  Cao: {high}\n"
        "  Trung bình: {medium}\n"
        "  Thấp: {low}\n"
    ),
    
    # Quarantine Messages
    "no_infected": "Không có file nhiễm để cách ly",
    "confirm_quarantine": "Cách ly {count} file nhiễm?",
    "quarantine_complete": "Đã cách ly {success}/{total} file",
    "select_file_restore": "Chọn file để khôi phục",
    "select_file_delete": "Chọn file để xóa",
    "confirm_restore": "Khôi phục {filename}?",
    "confirm_delete": "Xóa vĩnh viễn {filename}?",
    "restore_success": "Đã khôi phục file",
    "delete_success": "Đã xóa file",
    
    # Virus Scanner
    "virus_scanner_title": "🦠 QUÉT VIRUS - Quét và Cách ly",
    "quick_virus_scan": "⚡ Quét nhanh",
    "full_virus_scan": "🔍 Quét đầy đủ",
    "scan_folder": "📁 Quét thư mục",
    "quarantine_all": "🔒 Cách ly tất cả",
    "select_folder": "Chọn thư mục để quét",
    
    # Quarantine Tab
    "quarantine_title": "🔒 CÁCH LY - Quản lý file đã cô lập",
    "refresh": "🔄 Làm mới",
    "restore": "♻️ Khôi phục",
    "delete": "🗑️ Xóa",
}

# Log Messages - Thông báo nhật ký
LOG = {
    # Scanner
    "starting_scan": "Đang bắt đầu quét {mode}...",
    "running_module": "[{current}/{total}] Đang chạy module {module}...",
    "analyzing_results": "Đang phân tích kết quả...",
    "scan_completed": "Quét hoàn tất!",
    "scan_error": "Lỗi quét: {error}",
    "scan_stopped": "Quét đã dừng bởi người dùng",
    "unknown_module": "Module không xác định: {module}",
    
    # Network Analyzer
    "network_full_scan": "Đang bắt đầu quét mạng đầy đủ...",
    "network_quick_scan": "Đang bắt đầu quét mạng nhanh...",
    "network_completed": "Quét mạng hoàn tất",
    "scanning_connections": "Đang quét kết nối TCP/UDP...",
    "analyzing_dns": "Đang phân tích DNS cache...",
    "scanning_shares": "Đang quét chia sẻ mạng...",
    "analyzing_firewall": "Đang phân tích quy tắc tường lửa...",
    "looking_up_ips": "Đang tra cứu IP đáng ngờ...",
    
    # Process Analyzer
    "process_full_scan": "Đang bắt đầu quét tiến trình đầy đủ...",
    "process_quick_scan": "Đang bắt đầu quét tiến trình nhanh...",
    "process_completed": "Quét tiến trình hoàn tất",
    "scanning_processes": "Đang quét danh sách tiến trình...",
    "analyzing_tree": "Đang phân tích cây tiến trình...",
    "scanning_handles": "Đang quét handles tiến trình...",
    "analyzing_cpu": "Đang phân tích sử dụng CPU...",
    
    # Registry Analyzer
    "registry_full_scan": "Đang bắt đầu quét Registry đầy đủ...",
    "registry_quick_scan": "Đang bắt đầu quét Registry nhanh...",
    "registry_completed": "Quét Registry hoàn tất",
    "scanning_persistence": "Đang quét khóa persistence...",
    "scanning_services": "Đang quét khóa dịch vụ...",
    "checking_ifeo": "Đang kiểm tra IFEO hijacking...",
    "checking_appinit": "Đang kiểm tra AppInit_DLLs...",
    "scanning_bho": "Đang quét Browser Helper Objects...",
    
    # Disk Analyzer
    "disk_full_scan": "Đang bắt đầu quét ổ đĩa đầy đủ...",
    "disk_quick_scan": "Đang bắt đầu quét ổ đĩa nhanh...",
    "disk_completed": "Quét ổ đĩa hoàn tất",
    "analyzing_usage": "Đang phân tích dung lượng ổ đĩa...",
    "scanning_ads": "Đang quét Alternate Data Streams...",
    "scanning_ransomware": "Đang quét dấu hiệu ransomware...",
    "finding_recent": "Đang tìm file mới sửa đổi...",
    "checking_suspicious": "Đang kiểm tra vị trí đáng ngờ...",
    
    # Virus Scanner
    "virus_full_scan": "Đang bắt đầu quét virus đầy đủ...",
    "virus_quick_scan": "Đang bắt đầu quét virus nhanh...",
    "virus_completed": "Quét virus hoàn tất",
    "scanning_files": "Đang quét file...",
    "scanning_memory": "Đang quét tiến trình bộ nhớ...",
    "scanning_startup": "Đang quét mục khởi động...",
    
    # Quarantine
    "quarantined": "Đã cách ly: {source} -> {dest}",
    "restored": "Đã khôi phục: {name} -> {path}",
    "deleted": "Đã xóa: {name}",
    "permission_denied": "Quyền bị từ chối khi cách ly {path}",
    "quarantine_error": "Lỗi cách ly {path}: {error}",
    "restore_error": "Lỗi khôi phục {name}: {error}",
}

# Results - Kết quả
RESULTS = {
    # Summary Tab
    "summary_title": "📊 TÓM TẮT KẾT QUẢ QUÉT",
    "overall_risk": "Mức độ rủi ro tổng thể: {emoji} {risk}",
    "threat_stats": "THỐNG KÊ MỐI ĐE DỌA:",
    "critical": "🔴 Nghiêm trọng: {count}",
    "high": "🟠 Cao: {count}",
    "medium": "🟡 Trung bình: {count}",
    "low": "🔵 Thấp: {count}",
    "modules_completed": "CÁC MODULE ĐÃ HOÀN THÀNH:",
    "critical_findings": "🚨 PHÁT HIỆN NGHIÊM TRỌNG:",
    "scan_start": "Bắt đầu quét: {time}",
    "scan_end": "Kết thúc quét: {time}",
    
    # Network Tab
    "tcp_udp_connections": "=== KẾT NỐI TCP/UDP ===",
    "total_connections": "Tổng kết nối: {count}",
    "suspicious_count": "Đáng ngờ: {count}",
    "suspicious_ports": "Cổng đáng ngờ: {count}",
    "suspicious_connections": "KẾT NỐI ĐÁNG NGỜ:",
    "suspicious_ports_list": "CỔNG ĐÁNG NGỜ:",
    "dns_cache": "=== DNS CACHE ===",
    "dns_entries": "Số mục: {count}",
    "suspicious_domains": "Tên miền đáng ngờ: {count}",
    "suspicious_domains_list": "TÊN MIỀN ĐÁNG NGỜ:",
    "firewall_status": "=== TRẠNG THÁI TƯỜNG LỬA: {status} ===",
    "firewall_enabled": "ĐÃ BẬT",
    "firewall_disabled": "⚠️ ĐÃ TẮT",
    "suspicious_rules": "Phát hiện quy tắc đáng ngờ!",
    
    # Process Tab
    "process_list": "=== DANH SÁCH TIẾN TRÌNH ===",
    "total_processes": "Tổng tiến trình: {count}",
    "suspicious_processes": "TIẾN TRÌNH ĐÁNG NGỜ:",
    "cpu_usage": "=== SỬ DỤNG CPU ===",
    "high_cpu": "Tiến trình CPU cao: {count}",
    "suspicious_cryptominer": "Đáng ngờ (cryptominer): {count}",
    "possible_cryptominers": "CÓ THỂ LÀ CRYPTOMINER:",
    "suspicious_handles": "=== HANDLES ĐÁNG NGỜ ===",
    
    # Registry Tab
    "persistence_keys": "=== KHÓA PERSISTENCE ===",
    "total_entries": "Tổng số mục: {count}",
    "suspicious_persistence": "PERSISTENCE ĐÁNG NGỜ:",
    "ifeo_hijacking": "=== IFEO HIJACKING ===",
    "ifeo_entries": "Số mục IFEO: {count}",
    "ifeo_detected": "⚠️ PHÁT HIỆN IFEO HIJACK:",
    "appinit_dlls": "=== AppInit_DLLs: {status} ===",
    "appinit_enabled": "⚠️ ĐÃ BẬT",
    "appinit_disabled": "Đã tắt",
    "suspicious_services": "=== DỊCH VỤ ĐÁNG NGỜ ===",
    
    # Disk Tab
    "ransomware_check": "=== KIỂM TRA RANSOMWARE: {risk} ===",
    "ransomware_detected": "🚨 PHÁT HIỆN DẤU HIỆU RANSOMWARE! 🚨",
    "no_ransomware": "Không phát hiện dấu hiệu ransomware.",
    "recent_files": "=== FILE MỚI SỬA ĐỔI ===",
    "files_modified": "File sửa đổi (trong {hours}h): {count}",
    "mass_modification": "⚠️ PHÁT HIỆN SỬA ĐỔI HÀNG LOẠT - Có thể là ransomware!",
    "ads_title": "=== ALTERNATE DATA STREAMS ===",
    "total_ads": "Tổng ADS: {count}",
    "suspicious_ads": "ADS ĐÁNG NGỜ:",
    "suspicious_locations": "=== FILE THỰC THI Ở VỊ TRÍ ĐÁNG NGỜ ===",
    
    # Threat Tab
    "detected_threats": "⚠️ MỐI ĐE DỌA PHÁT HIỆN",
    "no_threats": "✅ Không phát hiện mối đe dọa đáng kể.",
    "system_clean": "Hệ thống của bạn có vẻ sạch.",
    "follow_best_practices": "Tiếp tục tuân thủ các thực hành bảo mật tốt nhất.",
    "critical_threats": "🔴 MỐI ĐE DỌA NGHIÊM TRỌNG:",
    "high_severity": "🟠 MỨC ĐỘ CAO:",
    "medium_severity": "🟡 MỨC ĐỘ TRUNG BÌNH:",
    "immediate_actions": "🚨 HÀNH ĐỘNG CẦN THỰC HIỆN NGAY:",
    "quick_fix": "Sửa nhanh: ",
    
    # Virus Tab
    "virus_results": "=== KẾT QUẢ QUÉT VIRUS ===",
    "files_scanned": "File đã quét: {count}",
    "threats_found": "Mối đe dọa phát hiện: {count}",
    "infected_files": "=== FILE NHIỄM ===",
    "no_infected": "✅ Không phát hiện file nhiễm.",
    
    # Quarantine Tab
    "file_col": "File",
    "original_path_col": "Đường dẫn gốc",
    "date_col": "Ngày",
    "threat_col": "Mối đe dọa",
}

# Risk Levels - Mức độ rủi ro
RISK = {
    "critical": "NGHIÊM TRỌNG",
    "high": "CAO",
    "medium": "TRUNG BÌNH",
    "low": "THẤP",
    "unknown": "KHÔNG XÁC ĐỊNH",
    "safe": "AN TOÀN",
}

# Threat Types - Loại mối đe dọa
THREATS = {
    "c2_connection": "Kết nối C&C",
    "backdoor_listening": "Backdoor đang lắng nghe",
    "firewall_disabled": "Tường lửa đã tắt",
    "dns_tunneling": "DNS Tunneling",
    "process_injection": "Process Injection",
    "cryptominer": "Cryptominer",
    "registry_persistence": "Registry Persistence",
    "ifeo_hijack": "IFEO Hijacking",
    "appinit_dlls": "AppInit DLLs",
    "ransomware_detected": "Phát hiện Ransomware",
    "mass_file_modification": "Sửa đổi file hàng loạt",
    "ads_malware": "Malware trong ADS",
    "malware_detected": "Phát hiện Malware",
}

# Scan Modes - Chế độ quét
MODES = {
    "quick": "NHANH",
    "full": "ĐẦY ĐỦ",
    "deep": "SÂU",
    "custom": "TÙY CHỈNH",
}


def get_risk_text(risk: str) -> str:
    """Lấy text tiếng Việt cho mức độ rủi ro"""
    return RISK.get(risk.lower(), risk.upper())


def get_threat_text(threat_type: str) -> str:
    """Lấy text tiếng Việt cho loại mối đe dọa"""
    return THREATS.get(threat_type, threat_type)


def get_mode_text(mode: str) -> str:
    """Lấy text tiếng Việt cho chế độ quét"""
    return MODES.get(mode.lower(), mode.upper())
