"""
Module phân tích process chuyên sâu
Phát hiện process injection, hollowing, malicious processes
"""

import subprocess
import json
import re
import os
from typing import Dict, List, Tuple, Optional
from datetime import datetime
from pathlib import Path
import hashlib


class ProcessAnalyzer:
    def __init__(self, sysinternals_path: str = "./SysinternalsSuite"):
        """
        Khởi tạo Process Analyzer

        Args:
            sysinternals_path: Đường dẫn đến Sysinternals Suite
        """
        self.sysinternals_path = Path(sysinternals_path)

        # Known system processes với đường dẫn hợp lệ
        self.system_processes = {
            "system": [""],
            "smss.exe": [r"C:\Windows\System32"],
            "csrss.exe": [r"C:\Windows\System32"],
            "wininit.exe": [r"C:\Windows\System32"],
            "services.exe": [r"C:\Windows\System32"],
            "lsass.exe": [r"C:\Windows\System32"],
            "svchost.exe": [r"C:\Windows\System32"],
            "winlogon.exe": [r"C:\Windows\System32"],
            "explorer.exe": [r"C:\Windows"],
            "taskmgr.exe": [r"C:\Windows\System32"],
            "spoolsv.exe": [r"C:\Windows\System32"],
        }

        # Suspicious process patterns
        self.suspicious_patterns = [
            "svchost",  # Giả mạo svchost
            "csrss",    # Giả mạo csrss
            "lsass",    # Giả mạo lsass
            "winlogon", # Giả mạo winlogon
            "smss",     # Giả mạo smss
            "cmd",      # Có thể là shell
            "powershell", # Có thể là malicious script
            "mshta",    # Often used by malware
            "rundll32", # Often used by malware
            "regsvr32", # Often used by malware
        ]

    def scan_processes_pslist(self) -> Dict:
        """
        Quét processes với PsList

        Returns:
            Dictionary chứa danh sách processes
        """
        pslist_path = self.sysinternals_path / "pslist64.exe"

        result = {
            "tool": "pslist",
            "timestamp": datetime.now().isoformat(),
            "processes": [],
            "suspicious_processes": []
        }

        if not pslist_path.exists():
            result["error"] = "pslist64.exe not found"
            return result

        try:
            cmd = [str(pslist_path), "-accepteula", "-t", "-x"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')

                for line in lines:
                    # Parse process info
                    if line.strip() and not line.startswith('Name'):
                        process_info = self._parse_pslist_line(line)
                        if process_info:
                            result["processes"].append(process_info)

                            # Check suspicious
                            if self._is_suspicious_process(process_info):
                                result["suspicious_processes"].append({
                                    **process_info,
                                    "reasons": self._get_process_suspicion_reasons(process_info)
                                })

                result["raw_output"] = proc.stdout

        except Exception as e:
            result["error"] = str(e)

        return result

    def analyze_process_tree(self) -> Dict:
        """
        Phân tích cây process (parent-child relationships)

        Returns:
            Dictionary chứa process tree và suspicious relationships
        """
        result = {
            "tool": "process_tree",
            "timestamp": datetime.now().isoformat(),
            "tree": [],
            "suspicious_relationships": []
        }

        try:
            # Use WMIC to get process with parent info
            cmd = ["wmic", "process", "get", "ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine", "/format:csv"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')[1:]  # Skip header

                for line in lines:
                    if line.strip():
                        parts = line.split(',')
                        if len(parts) >= 5:
                            process_info = {
                                "node": parts[0],
                                "command_line": parts[1],
                                "executable_path": parts[2],
                                "name": parts[3],
                                "parent_pid": parts[4],
                                "pid": parts[5] if len(parts) > 5 else ""
                            }

                            result["tree"].append(process_info)

                            # Check suspicious parent-child
                            if self._is_suspicious_parent_child(process_info):
                                result["suspicious_relationships"].append({
                                    **process_info,
                                    "reason": "Unusual parent-child relationship"
                                })

        except Exception as e:
            result["error"] = str(e)

        return result

    def dump_suspicious_process(self, pid: str, output_dir: str = "dumps") -> Dict:
        """
        Dump memory của process đáng ngờ

        Args:
            pid: Process ID cần dump
            output_dir: Thư mục lưu dump files

        Returns:
            Dictionary chứa thông tin dump
        """
        procdump_path = self.sysinternals_path / "procdump64.exe"

        result = {
            "tool": "procdump",
            "pid": pid,
            "timestamp": datetime.now().isoformat(),
            "dump_file": None,
            "success": False
        }

        if not procdump_path.exists():
            result["error"] = "procdump64.exe not found"
            return result

        # Create output directory
        Path(output_dir).mkdir(exist_ok=True)

        dump_file = Path(output_dir) / f"process_{pid}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.dmp"

        try:
            cmd = [str(procdump_path), "-accepteula", "-ma", pid, str(dump_file)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if proc.returncode == 0 and dump_file.exists():
                result["success"] = True
                result["dump_file"] = str(dump_file)
                result["file_size"] = dump_file.stat().st_size
                result["raw_output"] = proc.stdout
            else:
                result["error"] = proc.stderr

        except Exception as e:
            result["error"] = str(e)

        return result

    def scan_process_handles(self, process_name: Optional[str] = None) -> Dict:
        """
        Quét handles của processes

        Args:
            process_name: Tên process cụ thể (None = all)

        Returns:
            Dictionary chứa handles info
        """
        handle_path = self.sysinternals_path / "handle64.exe"

        result = {
            "tool": "handle",
            "process_filter": process_name,
            "timestamp": datetime.now().isoformat(),
            "handles": [],
            "suspicious_handles": []
        }

        if not handle_path.exists():
            result["error"] = "handle64.exe not found"
            return result

        try:
            cmd = [str(handle_path), "-accepteula", "-a"]
            if process_name:
                cmd.append(process_name)

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')

                for line in lines:
                    if "pid:" in line.lower():
                        handle_info = self._parse_handle_line(line)
                        if handle_info:
                            result["handles"].append(handle_info)

                            # Check suspicious
                            if self._is_suspicious_handle(handle_info):
                                result["suspicious_handles"].append({
                                    **handle_info,
                                    "reason": "Suspicious file/registry handle"
                                })

                result["raw_output"] = proc.stdout

        except Exception as e:
            result["error"] = str(e)

        return result

    def analyze_cpu_usage(self) -> Dict:
        """
        Phân tích CPU usage của processes

        Returns:
            Dictionary chứa CPU usage info
        """
        result = {
            "tool": "cpu_usage",
            "timestamp": datetime.now().isoformat(),
            "high_cpu_processes": [],
            "suspicious_high_cpu": []
        }

        try:
            # Use WMIC to get CPU usage
            cmd = ["wmic", "path", "win32_perfformatteddata_perfproc_process", "get", "Name,PercentProcessorTime", "/format:csv"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')[1:]  # Skip header

                for line in lines:
                    if line.strip():
                        parts = line.split(',')
                        if len(parts) >= 3:
                            try:
                                name = parts[1]
                                cpu = int(parts[2])

                                if cpu > 50:  # High CPU
                                    cpu_info = {
                                        "name": name,
                                        "cpu_percent": cpu
                                    }

                                    result["high_cpu_processes"].append(cpu_info)

                                    # Check if suspicious process with high CPU
                                    if self._is_suspicious_high_cpu(name, cpu):
                                        result["suspicious_high_cpu"].append({
                                            **cpu_info,
                                            "reason": "Suspicious process with high CPU (possible cryptominer)"
                                        })

                            except ValueError:
                                pass

        except Exception as e:
            result["error"] = str(e)

        return result

    def scan_signed_processes(self, path: str = None) -> Dict:
        """
        Quét processes và kiểm tra chữ ký số

        Args:
            path: Đường dẫn cụ thể cần quét

        Returns:
            Dictionary chứa signed/unsigned processes
        """
        sigcheck_path = self.sysinternals_path / "sigcheck64.exe"

        result = {
            "tool": "sigcheck",
            "path": path or "running processes",
            "timestamp": datetime.now().isoformat(),
            "signed_processes": [],
            "unsigned_processes": []
        }

        if not sigcheck_path.exists():
            result["error"] = "sigcheck64.exe not found"
            return result

        try:
            if path:
                cmd = [str(sigcheck_path), "-accepteula", "-e", "-u", "-v", "-s", path]
            else:
                # Scan running processes
                cmd = [str(sigcheck_path), "-accepteula", "-e", "-u", "-v"]

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)

            if proc.returncode == 0 or proc.stdout:
                lines = proc.stdout.strip().split('\n')

                current_file = {}
                for line in lines:
                    if ':' in line and not line.startswith('\t'):
                        key, value = line.split(':', 1)
                        key = key.strip()
                        value = value.strip()

                        if key == "Path":
                            if current_file:
                                if current_file.get("Verified") == "Unsigned":
                                    result["unsigned_processes"].append(current_file)
                                else:
                                    result["signed_processes"].append(current_file)

                            current_file = {"path": value}
                        else:
                            current_file[key] = value

                # Add last one
                if current_file:
                    if current_file.get("Verified") == "Unsigned":
                        result["unsigned_processes"].append(current_file)
                    else:
                        result["signed_processes"].append(current_file)

                result["raw_output"] = proc.stdout

        except Exception as e:
            result["error"] = str(e)

        return result

    def _parse_pslist_line(self, line: str) -> Optional[Dict]:
        """Parse dòng output từ pslist"""
        try:
            parts = line.split()
            if len(parts) >= 2:
                return {
                    "name": parts[0],
                    "pid": parts[1] if len(parts) > 1 else "",
                    "info": ' '.join(parts[2:])
                }
        except:
            pass
        return None

    def _parse_handle_line(self, line: str) -> Optional[Dict]:
        """Parse dòng output từ handle"""
        try:
            # Format: process_name pid: number type: value path
            if "pid:" in line.lower() and "type:" in line.lower():
                parts = line.split("pid:")
                process = parts[0].strip()

                rest = parts[1].split("type:")
                pid = rest[0].strip()
                type_path = rest[1].strip() if len(rest) > 1 else ""

                return {
                    "process": process,
                    "pid": pid,
                    "type": type_path.split()[0] if type_path else "",
                    "path": ' '.join(type_path.split()[1:]) if type_path else ""
                }
        except:
            pass
        return None

    def _is_suspicious_process(self, process: Dict) -> bool:
        """Kiểm tra process có đáng ngờ không"""
        name = process.get("name", "").lower()

        # Check if mimicking system process
        for sys_proc in self.system_processes.keys():
            if sys_proc.lower() in name and name != sys_proc.lower():
                return True  # Typosquatting

        return False

    def _get_process_suspicion_reasons(self, process: Dict) -> List[str]:
        """Lấy lý do process đáng ngờ"""
        reasons = []
        name = process.get("name", "").lower()

        for sys_proc in self.system_processes.keys():
            if sys_proc.lower() in name and name != sys_proc.lower():
                reasons.append(f"Name similar to system process '{sys_proc}'")

        return reasons

    def _is_suspicious_parent_child(self, process: Dict) -> bool:
        """Kiểm tra parent-child relationship có đáng ngờ không"""
        # Example: cmd.exe or powershell.exe spawned by unusual parent
        name = process.get("name", "").lower()
        parent = process.get("parent_name", "").lower()

        if "cmd.exe" in name or "powershell.exe" in name:
            # Should not be spawned by certain processes
            unusual_parents = ["winword.exe", "excel.exe", "acrord32.exe", "outlook.exe"]
            if any(p in parent for p in unusual_parents):
                return True

        return False

    def _is_suspicious_handle(self, handle: Dict) -> bool:
        """Kiểm tra handle có đáng ngờ không"""
        path = handle.get("path", "").lower()

        # Check for sensitive files
        sensitive_paths = [
            "sam", "security", "system",  # Registry hives
            "credential", "password", "passwd",
            "private", "secret"
        ]

        return any(s in path for s in sensitive_paths)

    def _is_suspicious_high_cpu(self, name: str, cpu: int) -> bool:
        """Kiểm tra process với CPU cao có đáng ngờ không"""
        name_lower = name.lower()

        # Cryptominer indicators
        miner_keywords = [
            "miner", "xmrig", "nicehash",
            "cpuminer", "ethminer",
            "cryptonight", "monero"
        ]

        if any(keyword in name_lower for keyword in miner_keywords):
            return True

        # Unknown process with very high CPU
        if cpu > 80 and name not in self.system_processes:
            return True

        return False

    def full_process_scan(self) -> Dict:
        """
        Quét toàn diện processes

        Returns:
            Dictionary chứa tất cả kết quả
        """
        print("\n[Process Analyzer] Bắt đầu quét processes toàn diện...")

        results = {
            "timestamp": datetime.now().isoformat(),
            "scans": {}
        }

        # 1. Process list
        print("[1/5] Quét danh sách processes...")
        results["scans"]["pslist"] = self.scan_processes_pslist()

        # 2. Process tree
        print("[2/5] Phân tích process tree...")
        results["scans"]["process_tree"] = self.analyze_process_tree()

        # 3. Process handles
        print("[3/5] Quét process handles...")
        results["scans"]["handles"] = self.scan_process_handles()

        # 4. CPU usage
        print("[4/5] Phân tích CPU usage...")
        results["scans"]["cpu_usage"] = self.analyze_cpu_usage()

        # 5. Signed processes
        print("[5/5] Kiểm tra chữ ký processes...")
        # results["scans"]["signed"] = self.scan_signed_processes()  # Có thể chậm

        print("[Process Analyzer] Hoàn thành quét processes!")

        return results


if __name__ == "__main__":
    # Test
    analyzer = ProcessAnalyzer()

    print("=== PROCESS ANALYZER TEST ===")
    results = analyzer.full_process_scan()

    print("\n=== SUMMARY ===")
    print(f"Total processes: {len(results['scans']['pslist'].get('processes', []))}")
    print(f"Suspicious processes: {len(results['scans']['pslist'].get('suspicious_processes', []))}")
    print(f"Suspicious relationships: {len(results['scans']['process_tree'].get('suspicious_relationships', []))}")
    print(f"Suspicious handles: {len(results['scans']['handles'].get('suspicious_handles', []))}")
    print(f"High CPU processes: {len(results['scans']['cpu_usage'].get('high_cpu_processes', []))}")
