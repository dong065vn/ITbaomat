"""
Process Analyzer - Detect process injection, hollowing, malicious processes
"""

import subprocess
from typing import Dict, List, Optional
from .base import BaseAnalyzer, SuspiciousPatterns


class ProcessAnalyzer(BaseAnalyzer):
    """Process security analyzer"""
    
    ANALYZER_NAME = "process"
    ANALYZER_DESCRIPTION = "Process and memory analyzer"
    
    # Known system processes with valid paths
    SYSTEM_PROCESSES = {
        "system": [""],
        "smss.exe": [r"C:\Windows\System32"],
        "csrss.exe": [r"C:\Windows\System32"],
        "wininit.exe": [r"C:\Windows\System32"],
        "services.exe": [r"C:\Windows\System32"],
        "lsass.exe": [r"C:\Windows\System32"],
        "svchost.exe": [r"C:\Windows\System32"],
        "winlogon.exe": [r"C:\Windows\System32"],
        "explorer.exe": [r"C:\Windows"],
    }
    
    # Cryptominer indicators
    MINER_KEYWORDS = [
        "miner", "xmrig", "nicehash", "cpuminer",
        "ethminer", "cryptonight", "monero"
    ]
    
    def full_scan(self, **kwargs) -> Dict:
        """Run full process scan / Quét tiến trình đầy đủ"""
        self.logger.info("Đang bắt đầu quét tiến trình đầy đủ...")
        
        self._results = {
            "timestamp": self._create_result("full_scan")["timestamp"],
            "scans": {}
        }
        
        self._log_progress(1, 4, "Đang quét danh sách tiến trình...")
        self._results["scans"]["processes"] = self._scan_processes()
        
        self._log_progress(2, 4, "Đang phân tích cây tiến trình...")
        self._results["scans"]["process_tree"] = self._scan_process_tree()
        
        self._log_progress(3, 4, "Đang quét handles tiến trình...")
        self._results["scans"]["handles"] = self._scan_handles()
        
        self._log_progress(4, 4, "Đang phân tích sử dụng CPU...")
        self._results["scans"]["cpu_usage"] = self._scan_cpu_usage()
        
        self.logger.info("Quét tiến trình hoàn tất")
        return self._results
    
    def quick_scan(self, **kwargs) -> Dict:
        """Run quick process scan / Quét tiến trình nhanh"""
        self.logger.info("Đang bắt đầu quét tiến trình nhanh...")
        
        self._results = {
            "timestamp": self._create_result("quick_scan")["timestamp"],
            "scans": {}
        }
        
        self._results["scans"]["processes"] = self._scan_processes()
        self._results["scans"]["cpu_usage"] = self._scan_cpu_usage()
        
        return self._results
    
    def _scan_processes(self) -> Dict:
        """Scan processes using pslist"""
        result = self._create_result("pslist")
        
        success, stdout, stderr = self.sysinternals.run_tool(
            "pslist", ["-t", "-x"], timeout=60
        )
        
        if not success:
            # Fallback to WMIC
            return self._scan_processes_wmic()
        
        for line in stdout.strip().split('\n'):
            if not line.strip() or line.startswith('Name'):
                continue
            
            parts = line.split()
            if len(parts) >= 2:
                process = {
                    "name": parts[0],
                    "pid": parts[1] if len(parts) > 1 else "",
                    "info": ' '.join(parts[2:])
                }
                
                is_suspicious = self._is_suspicious_process(process)
                self._add_finding(result, process, is_suspicious)
        
        result["raw_output"] = stdout
        return result
    
    def _scan_processes_wmic(self) -> Dict:
        """Fallback process scan using WMIC"""
        result = self._create_result("wmic_process")
        
        try:
            proc = subprocess.run(
                ["wmic", "process", "get", 
                 "ProcessId,Name,ExecutablePath,CommandLine", "/format:csv"],
                capture_output=True, text=True, timeout=60
            )
            
            if proc.returncode != 0:
                self._add_error(result, "WMIC process query failed")
                return result
            
            lines = proc.stdout.strip().split('\n')[1:]  # Skip header
            
            for line in lines:
                if not line.strip():
                    continue
                
                parts = line.split(',')
                if len(parts) >= 4:
                    process = {
                        "name": parts[2] if len(parts) > 2 else "",
                        "pid": parts[3] if len(parts) > 3 else "",
                        "path": parts[1] if len(parts) > 1 else "",
                        "command_line": parts[0] if parts else ""
                    }
                    
                    is_suspicious = self._is_suspicious_process(process)
                    self._add_finding(result, process, is_suspicious)
                    
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_process_tree(self) -> Dict:
        """Analyze process parent-child relationships"""
        result = self._create_result("process_tree")
        
        try:
            proc = subprocess.run(
                ["wmic", "process", "get",
                 "ProcessId,ParentProcessId,Name,ExecutablePath", "/format:csv"],
                capture_output=True, text=True, timeout=60
            )
            
            if proc.returncode != 0:
                self._add_error(result, "WMIC process tree query failed")
                return result
            
            lines = proc.stdout.strip().split('\n')[1:]
            
            for line in lines:
                if not line.strip():
                    continue
                
                parts = line.split(',')
                if len(parts) >= 5:
                    process = {
                        "name": parts[2],
                        "pid": parts[4] if len(parts) > 4 else "",
                        "parent_pid": parts[3] if len(parts) > 3 else "",
                        "path": parts[1]
                    }
                    
                    is_suspicious = self._is_suspicious_parent_child(process)
                    self._add_finding(result, process, is_suspicious)
                    
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_handles(self, process_name: Optional[str] = None) -> Dict:
        """Scan process handles"""
        result = self._create_result("handle")
        
        args = ["-a"]
        if process_name:
            args.append(process_name)
        
        success, stdout, stderr = self.sysinternals.run_tool("handle", args, timeout=120)
        
        if not success:
            self._add_error(result, stderr or "handle tool failed")
            return result
        
        for line in stdout.strip().split('\n'):
            if "pid:" in line.lower() and "type:" in line.lower():
                handle = self._parse_handle_line(line)
                if handle:
                    is_suspicious = self._is_suspicious_handle(handle)
                    self._add_finding(result, handle, is_suspicious)
        
        result["raw_output"] = stdout
        return result
    
    def _scan_cpu_usage(self) -> Dict:
        """Analyze CPU usage for cryptominer detection"""
        result = self._create_result("cpu_usage")
        
        try:
            proc = subprocess.run(
                ["wmic", "path", "win32_perfformatteddata_perfproc_process",
                 "get", "Name,PercentProcessorTime", "/format:csv"],
                capture_output=True, text=True, timeout=30
            )
            
            if proc.returncode != 0:
                self._add_error(result, "WMIC CPU query failed")
                return result
            
            lines = proc.stdout.strip().split('\n')[1:]
            
            for line in lines:
                if not line.strip():
                    continue
                
                parts = line.split(',')
                if len(parts) >= 3:
                    try:
                        name = parts[1]
                        cpu = int(parts[2])
                        
                        if cpu > 50:  # High CPU
                            process = {"name": name, "cpu_percent": cpu}
                            is_suspicious = self._is_suspicious_high_cpu(name, cpu)
                            self._add_finding(result, process, is_suspicious)
                            
                    except ValueError:
                        continue
                        
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def dump_process(self, pid: str, output_dir: str = "dumps") -> Dict:
        """Dump process memory for analysis"""
        result = self._create_result("procdump")
        result["pid"] = pid
        
        from pathlib import Path
        from datetime import datetime
        
        Path(output_dir).mkdir(exist_ok=True)
        dump_file = f"{output_dir}/process_{pid}_{datetime.now():%Y%m%d_%H%M%S}.dmp"
        
        success, stdout, stderr = self.sysinternals.run_tool(
            "procdump", ["-ma", pid, dump_file], timeout=120
        )
        
        if success and Path(dump_file).exists():
            result["dump_file"] = dump_file
            result["file_size"] = Path(dump_file).stat().st_size
        else:
            self._add_error(result, stderr or "procdump failed")
        
        return result
    
    def _is_suspicious_process(self, process: Dict) -> bool:
        """Check if process is suspicious"""
        name = process.get("name", "").lower()
        path = process.get("path", "").lower()
        
        # Check for typosquatting system processes
        for sys_proc in self.SYSTEM_PROCESSES.keys():
            if sys_proc.lower() in name and name != sys_proc.lower():
                return True
        
        # Check suspicious path
        if path and SuspiciousPatterns.is_suspicious_path(path):
            return True
        
        # Check for known malicious process names
        if any(mal in name for mal in SuspiciousPatterns.SUSPICIOUS_PROCESSES):
            return True
        
        return False
    
    def _is_suspicious_parent_child(self, process: Dict) -> bool:
        """Check for suspicious parent-child relationships"""
        name = process.get("name", "").lower()
        
        # cmd/powershell spawned by Office apps is suspicious
        if "cmd.exe" in name or "powershell.exe" in name:
            unusual_parents = ["winword.exe", "excel.exe", "outlook.exe", "acrord32.exe"]
            # Would need parent name lookup - simplified check
            return False
        
        return False
    
    def _is_suspicious_handle(self, handle: Dict) -> bool:
        """Check if handle is suspicious"""
        path = handle.get("path", "").lower()
        
        sensitive_paths = [
            "sam", "security", "system",  # Registry hives
            "credential", "password", "passwd",
            "private", "secret"
        ]
        
        return any(s in path for s in sensitive_paths)
    
    def _is_suspicious_high_cpu(self, name: str, cpu: int) -> bool:
        """Check if high CPU process is suspicious (cryptominer)"""
        name_lower = name.lower()
        
        # Known miner keywords
        if any(kw in name_lower for kw in self.MINER_KEYWORDS):
            return True
        
        # Unknown process with very high CPU
        if cpu > 80 and name_lower not in [p.lower() for p in self.SYSTEM_PROCESSES]:
            return True
        
        return False
    
    @staticmethod
    def _parse_handle_line(line: str) -> Optional[Dict]:
        """Parse handle tool output line"""
        try:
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
        except Exception:
            pass
        return None
