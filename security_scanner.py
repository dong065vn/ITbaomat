"""
Module quét bảo mật sử dụng Sysinternals Suite
Phát hiện các mối đe dọa bảo mật trên hệ thống Windows
"""

import subprocess
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
import csv
from typing import Dict, List, Tuple, Optional
import platform
import tempfile

class SecurityScanner:
    def __init__(self, config_path: str = "sysinternals_config.json"):
        """
        Khởi tạo Security Scanner

        Args:
            config_path: Đường dẫn đến file cấu hình
        """
        self.config_path = config_path
        self.config = self.load_config()
        self.sysinternals_path = Path(self.config.get("sysinternals_path", "./SysinternalsSuite"))
        self.results = {}
        self.scan_start_time = None
        self.scan_end_time = None

        # Kiểm tra quyền admin
        self.is_admin = self.check_admin_rights()

    def load_config(self) -> Dict:
        """Load cấu hình từ file JSON"""
        try:
            with open(self.config_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"[ERROR] Không thể load config: {e}")
            return {}

    def check_admin_rights(self) -> bool:
        """Kiểm tra xem có quyền admin không"""
        if platform.system() == 'Windows':
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except:
                return False
        return False

    def get_tool_path(self, tool_name: str) -> Optional[Path]:
        """
        Lấy đường dẫn đầy đủ của công cụ

        Args:
            tool_name: Tên công cụ trong config

        Returns:
            Path đến executable hoặc None nếu không tìm thấy
        """
        tool_config = self.config.get("tools", {}).get(tool_name, {})
        executable = tool_config.get("executable")

        if not executable:
            return None

        tool_path = self.sysinternals_path / executable

        if not tool_path.exists():
            print(f"[WARNING] Không tìm thấy: {tool_path}")
            return None

        return tool_path

    def run_tool(self, tool_name: str, target_path: Optional[str] = None,
                 additional_params: List[str] = None) -> Tuple[bool, str, str]:
        """
        Chạy một công cụ Sysinternals

        Args:
            tool_name: Tên công cụ
            target_path: Đường dẫn mục tiêu (file/folder)
            additional_params: Tham số bổ sung

        Returns:
            (success, stdout, stderr)
        """
        tool_path = self.get_tool_path(tool_name)
        if not tool_path:
            return False, "", f"Không tìm thấy công cụ: {tool_name}"

        tool_config = self.config["tools"][tool_name]
        params = tool_config.get("params", []).copy()

        if additional_params:
            params.extend(additional_params)

        if target_path:
            params.append(target_path)

        cmd = [str(tool_path)] + params

        print(f"[INFO] Đang chạy: {tool_config['name']}...")
        print(f"[CMD] {' '.join(cmd)}")

        try:
            # Tạo temp file cho output nếu cần
            with tempfile.NamedTemporaryFile(mode='w+', delete=False, suffix='.txt') as tmp_file:
                tmp_filename = tmp_file.name

            # Chạy command
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,  # Timeout 5 phút
                errors='replace'
            )

            stdout = result.stdout
            stderr = result.stderr

            # Xóa temp file
            try:
                os.unlink(tmp_filename)
            except:
                pass

            if result.returncode == 0 or stdout:
                return True, stdout, stderr
            else:
                return False, stdout, stderr

        except subprocess.TimeoutExpired:
            return False, "", "Command timeout (>5 phút)"
        except Exception as e:
            return False, "", f"Lỗi khi chạy command: {str(e)}"

    def scan_autoruns(self, target_path: Optional[str] = None) -> Dict:
        """
        Quét các chương trình tự khởi động

        Returns:
            Dictionary chứa kết quả quét
        """
        success, stdout, stderr = self.run_tool("autoruns", target_path)

        result = {
            "tool": "autoruns",
            "success": success,
            "timestamp": datetime.now().isoformat(),
            "findings": [],
            "raw_output": stdout,
            "errors": stderr
        }

        if success and stdout:
            # Parse CSV output
            lines = stdout.strip().split('\n')
            if len(lines) > 1:
                try:
                    reader = csv.DictReader(lines)
                    for row in reader:
                        # Kiểm tra các dấu hiệu đáng ngờ
                        suspicious = False
                        reasons = []

                        image_path = row.get('Image Path', '')
                        publisher = row.get('Publisher', '')
                        entry_location = row.get('Entry Location', '')

                        # Không có publisher
                        if not publisher or publisher == '(Not verified)':
                            suspicious = True
                            reasons.append("Không có chữ ký số hợp lệ")

                        # Đường dẫn đáng ngờ
                        suspicious_paths = [
                            '\\temp\\', '\\tmp\\', 'appdata\\local\\temp',
                            '\\users\\public\\', '\\programdata\\',
                            '\\windows\\temp\\'
                        ]

                        if any(path in image_path.lower() for path in suspicious_paths):
                            suspicious = True
                            reasons.append("Đường dẫn đáng ngờ")

                        if suspicious:
                            result["findings"].append({
                                "entry": row.get('Entry', ''),
                                "location": entry_location,
                                "image_path": image_path,
                                "publisher": publisher,
                                "description": row.get('Description', ''),
                                "reasons": reasons,
                                "severity": "high"
                            })
                except Exception as e:
                    result["parse_error"] = str(e)

        return result

    def scan_sigcheck(self, target_path: str) -> Dict:
        """
        Kiểm tra chữ ký số của file/folder

        Args:
            target_path: Đường dẫn cần kiểm tra

        Returns:
            Dictionary chứa kết quả
        """
        success, stdout, stderr = self.run_tool("sigcheck", target_path)

        result = {
            "tool": "sigcheck",
            "target": target_path,
            "success": success,
            "timestamp": datetime.now().isoformat(),
            "findings": [],
            "raw_output": stdout,
            "errors": stderr
        }

        if success and stdout:
            lines = stdout.strip().split('\n')
            current_file = None

            for line in lines:
                if ':' in line:
                    key, value = line.split(':', 1)
                    key = key.strip()
                    value = value.strip()

                    if key == 'Path':
                        if current_file:
                            result["findings"].append(current_file)
                        current_file = {"path": value}
                    elif current_file:
                        current_file[key.lower().replace(' ', '_')] = value

            if current_file:
                result["findings"].append(current_file)

            # Phát hiện file không có chữ ký
            unsigned_files = [
                f for f in result["findings"]
                if f.get("verified") == "Unsigned" or not f.get("verified")
            ]

            result["unsigned_count"] = len(unsigned_files)
            result["total_files"] = len(result["findings"])

        return result

    def scan_listdlls(self, process_name: Optional[str] = None) -> Dict:
        """
        Liệt kê DLL được load

        Args:
            process_name: Tên process cần kiểm tra (None = tất cả)

        Returns:
            Dictionary chứa kết quả
        """
        params = []
        if process_name:
            params.append(process_name)

        success, stdout, stderr = self.run_tool("listdlls", additional_params=params)

        result = {
            "tool": "listdlls",
            "process_filter": process_name,
            "success": success,
            "timestamp": datetime.now().isoformat(),
            "findings": [],
            "raw_output": stdout,
            "errors": stderr
        }

        if success and stdout:
            lines = stdout.strip().split('\n')
            current_process = None

            for line in lines:
                line = line.strip()

                # Dòng process mới
                if line and not line.startswith(' ') and 'pid:' in line.lower():
                    if current_process and current_process.get("suspicious_dlls"):
                        result["findings"].append(current_process)

                    current_process = {
                        "process_info": line,
                        "dlls": [],
                        "suspicious_dlls": []
                    }

                # Dòng DLL
                elif current_process and line.startswith('0x'):
                    dll_info = line.split()
                    if len(dll_info) >= 2:
                        dll_path = ' '.join(dll_info[1:])
                        current_process["dlls"].append(dll_path)

                        # Kiểm tra DLL đáng ngờ
                        if self.is_suspicious_dll(dll_path):
                            current_process["suspicious_dlls"].append({
                                "path": dll_path,
                                "reason": self.get_dll_suspicion_reason(dll_path)
                            })

            if current_process and current_process.get("suspicious_dlls"):
                result["findings"].append(current_process)

        return result

    def is_suspicious_dll(self, dll_path: str) -> bool:
        """Kiểm tra xem DLL có đáng ngờ không"""
        dll_lower = dll_path.lower()

        suspicious_indicators = [
            '\\temp\\', '\\tmp\\', 'appdata\\local\\temp',
            '\\users\\public\\', '\\programdata\\',
            'inject', 'hook', 'crack', 'keygen', 'patch'
        ]

        return any(indicator in dll_lower for indicator in suspicious_indicators)

    def get_dll_suspicion_reason(self, dll_path: str) -> str:
        """Lấy lý do DLL đáng ngờ"""
        dll_lower = dll_path.lower()

        if '\\temp\\' in dll_lower or '\\tmp\\' in dll_lower:
            return "DLL trong thư mục temp"
        if 'inject' in dll_lower:
            return "Tên chứa 'inject' - có thể là DLL injection"
        if 'hook' in dll_lower:
            return "Tên chứa 'hook' - có thể là hooking tool"
        if any(word in dll_lower for word in ['crack', 'keygen', 'patch']):
            return "Tên chứa từ khóa liên quan đến crack/keygen"
        if '\\users\\public\\' in dll_lower:
            return "DLL trong thư mục Public - bất thường"

        return "Đường dẫn đáng ngờ"

    def scan_streams(self, target_path: str) -> Dict:
        """
        Tìm Alternate Data Streams (ADS)

        Args:
            target_path: Đường dẫn cần quét

        Returns:
            Dictionary chứa kết quả
        """
        success, stdout, stderr = self.run_tool("streams", target_path)

        result = {
            "tool": "streams",
            "target": target_path,
            "success": success,
            "timestamp": datetime.now().isoformat(),
            "findings": [],
            "raw_output": stdout,
            "errors": stderr
        }

        if success and stdout:
            lines = stdout.strip().split('\n')

            for line in lines:
                if ':' in line and not line.startswith('Streams'):
                    parts = line.split(':')
                    if len(parts) >= 3:
                        file_path = parts[0].strip()
                        stream_name = parts[1].strip()
                        size_info = parts[2].strip() if len(parts) > 2 else ""

                        # Zone.Identifier là bình thường, nhưng vẫn ghi nhận
                        severity = "low" if stream_name == "Zone.Identifier" else "high"

                        result["findings"].append({
                            "file": file_path,
                            "stream": stream_name,
                            "size": size_info,
                            "severity": severity,
                            "note": "Zone.Identifier bình thường - đánh dấu file download"
                                   if stream_name == "Zone.Identifier"
                                   else "ADS đáng ngờ - có thể chứa malware"
                        })

        return result

    def scan_handle(self, target_path: Optional[str] = None) -> Dict:
        """
        Liệt kê các handle đang mở

        Args:
            target_path: Filter theo đường dẫn cụ thể

        Returns:
            Dictionary chứa kết quả
        """
        params = []
        if target_path:
            params.append(target_path)

        success, stdout, stderr = self.run_tool("handle", additional_params=params)

        result = {
            "tool": "handle",
            "target": target_path,
            "success": success,
            "timestamp": datetime.now().isoformat(),
            "findings": [],
            "raw_output": stdout,
            "errors": stderr
        }

        if success and stdout:
            lines = stdout.strip().split('\n')

            for line in lines:
                if 'pid:' in line.lower() and 'type:' in line.lower():
                    result["findings"].append({"info": line.strip()})

        return result

    def quick_scan(self) -> Dict:
        """
        Thực hiện quét nhanh hệ thống

        Returns:
            Dictionary chứa tất cả kết quả
        """
        self.scan_start_time = datetime.now()
        print("\n" + "="*60)
        print("BẮT ĐẦU QUÉT NHANH HỆ THỐNG")
        print("="*60)

        if not self.is_admin:
            print("\n[WARNING] Không có quyền Administrator!")
            print("Một số tính năng có thể không hoạt động đầy đủ.")
            print("Khuyến nghị: Chạy lại với quyền Administrator\n")

        results = {}

        # 1. Quét Autoruns
        print("\n[1/4] Quét chương trình tự khởi động...")
        results['autoruns'] = self.scan_autoruns()

        # 2. Quét chữ ký trong System32
        print("\n[2/4] Kiểm tra chữ ký file System32...")
        system32_path = os.path.join(os.environ.get('WINDIR', 'C:\\Windows'), 'System32')
        results['sigcheck_system32'] = self.scan_sigcheck(system32_path)

        # 3. Quét DLL
        print("\n[3/4] Quét DLL đang load...")
        results['listdlls'] = self.scan_listdlls()

        # 4. Quét ADS trong thư mục người dùng
        print("\n[4/4] Tìm Alternate Data Streams...")
        user_profile = os.environ.get('USERPROFILE', 'C:\\Users')
        results['streams'] = self.scan_streams(user_profile)

        self.scan_end_time = datetime.now()
        self.results = results

        print("\n" + "="*60)
        print("HOÀN THÀNH QUÉT")
        print(f"Thời gian: {(self.scan_end_time - self.scan_start_time).total_seconds():.2f} giây")
        print("="*60)

        return results

    def full_scan(self, target_paths: Optional[List[str]] = None) -> Dict:
        """
        Thực hiện quét toàn diện

        Args:
            target_paths: Danh sách đường dẫn cần quét

        Returns:
            Dictionary chứa tất cả kết quả
        """
        self.scan_start_time = datetime.now()
        print("\n" + "="*60)
        print("BẮT ĐẦU QUÉT TOÀN DIỆN HỆ THỐNG")
        print("="*60)

        if not self.is_admin:
            print("\n[WARNING] Không có quyền Administrator!")
            print("Quét toàn diện yêu cầu quyền Administrator.")
            print("Một số kết quả có thể không chính xác.\n")

        # Thực hiện quick scan trước
        results = self.quick_scan()

        # Bổ sung thêm các scan khác
        if not target_paths:
            target_paths = [
                os.environ.get('WINDIR', 'C:\\Windows'),
                os.path.join(os.environ.get('PROGRAMFILES', 'C:\\Program Files')),
                os.path.join(os.environ.get('PROGRAMFILES(X86)', 'C:\\Program Files (x86)')),
                os.environ.get('USERPROFILE', 'C:\\Users')
            ]

        print("\n[Bổ sung] Quét handle...")
        results['handles'] = self.scan_handle()

        self.scan_end_time = datetime.now()
        self.results = results

        print("\n" + "="*60)
        print("HOÀN THÀNH QUÉT TOÀN DIỆN")
        print(f"Thời gian: {(self.scan_end_time - self.scan_start_time).total_seconds():.2f} giây")
        print("="*60)

        return results

    def custom_scan(self, tools: List[str], target_path: Optional[str] = None) -> Dict:
        """
        Quét tùy chỉnh với các công cụ được chọn

        Args:
            tools: Danh sách tên công cụ cần chạy
            target_path: Đường dẫn mục tiêu

        Returns:
            Dictionary chứa kết quả
        """
        self.scan_start_time = datetime.now()
        results = {}

        print("\n" + "="*60)
        print(f"BẮT ĐẦU QUÉT TÙY CHỈNH - {len(tools)} công cụ")
        print("="*60)

        for i, tool in enumerate(tools, 1):
            print(f"\n[{i}/{len(tools)}] Chạy {tool}...")

            if tool == "autoruns":
                results[tool] = self.scan_autoruns(target_path)
            elif tool == "sigcheck":
                results[tool] = self.scan_sigcheck(target_path or ".")
            elif tool == "listdlls":
                results[tool] = self.scan_listdlls()
            elif tool == "streams":
                results[tool] = self.scan_streams(target_path or ".")
            elif tool == "handle":
                results[tool] = self.scan_handle(target_path)
            else:
                print(f"[WARNING] Công cụ '{tool}' chưa được hỗ trợ")

        self.scan_end_time = datetime.now()
        self.results = results

        print("\n" + "="*60)
        print("HOÀN THÀNH QUÉT TÙY CHỈNH")
        print(f"Thời gian: {(self.scan_end_time - self.scan_start_time).total_seconds():.2f} giây")
        print("="*60)

        return results

    def get_summary(self) -> Dict:
        """
        Tạo tóm tắt kết quả quét

        Returns:
            Dictionary chứa thống kê tổng quan
        """
        if not self.results:
            return {"error": "Chưa có kết quả quét"}

        summary = {
            "scan_time": {
                "start": self.scan_start_time.isoformat() if self.scan_start_time else None,
                "end": self.scan_end_time.isoformat() if self.scan_end_time else None,
                "duration_seconds": (self.scan_end_time - self.scan_start_time).total_seconds()
                                   if self.scan_start_time and self.scan_end_time else 0
            },
            "tools_used": list(self.results.keys()),
            "total_findings": 0,
            "severity_counts": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "findings_by_tool": {}
        }

        for tool, result in self.results.items():
            findings_count = len(result.get("findings", []))
            summary["total_findings"] += findings_count
            summary["findings_by_tool"][tool] = findings_count

            # Đếm severity
            for finding in result.get("findings", []):
                severity = finding.get("severity", "medium")
                if severity in summary["severity_counts"]:
                    summary["severity_counts"][severity] += 1

        return summary


if __name__ == "__main__":
    # Test
    scanner = SecurityScanner()

    print("=== SYSINTERNALS SECURITY SCANNER ===")
    print(f"Admin rights: {scanner.is_admin}")
    print(f"Sysinternals path: {scanner.sysinternals_path}")

    # Uncomment để test
    # results = scanner.quick_scan()
    # summary = scanner.get_summary()
    # print(json.dumps(summary, indent=2, ensure_ascii=False))
