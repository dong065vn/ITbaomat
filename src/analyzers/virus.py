"""
Virus Scanner - Signature and heuristic-based malware detection
"""

import os
import hashlib
import shutil
import json
import math
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
from .base import BaseAnalyzer, SuspiciousPatterns


class VirusScanner(BaseAnalyzer):
    """Virus and malware scanner"""
    
    ANALYZER_NAME = "virus"
    ANALYZER_DESCRIPTION = "Virus and malware scanner with quarantine"
    
    QUARANTINE_DIR = "quarantine"
    
    # Known virus signatures (MD5)
    KNOWN_SIGNATURES = {
        "44d88612fea8a8f36de82e1278abb02f": {"name": "EICAR-Test-File", "severity": "test"},
        "e99a18c428cb38d5f260853678922e03": {"name": "Trojan.Generic", "severity": "high"},
    }
    
    # Suspicious strings for heuristic detection
    SUSPICIOUS_STRINGS = [
        # Keyloggers
        b'GetAsyncKeyState', b'SetWindowsHookEx', b'keylogger',
        # Process injection
        b'VirtualAllocEx', b'WriteProcessMemory', b'CreateRemoteThread',
        # Anti-analysis
        b'IsDebuggerPresent', b'CheckRemoteDebuggerPresent',
        # Network (C2)
        b'URLDownloadToFile', b'WinHttpOpen',
        # Ransomware
        b'CryptEncrypt', b'bitcoin', b'ransom',
        # Credential theft
        b'mimikatz', b'sekurlsa', b'credential',
    ]
    
    # Packed executable indicators
    PACKED_SECTIONS = ['.upx', '.aspack', '.petite', '.mpress', '.vmp']
    
    def __init__(self, sysinternals_path: str = "SysinternalsSuite"):
        super().__init__(sysinternals_path)
        self.quarantine_path = Path(self.QUARANTINE_DIR)
        self._setup_quarantine()
        self.files_scanned = 0
        self.threats_found = []
    
    def _setup_quarantine(self):
        """Setup quarantine directory"""
        self.quarantine_path.mkdir(exist_ok=True)
        
        log_file = self.quarantine_path / "quarantine_log.json"
        if not log_file.exists():
            with open(log_file, 'w') as f:
                json.dump({"quarantined_files": [], "created": datetime.now().isoformat()}, f)
    
    def full_scan(self, paths: List[str] = None, **kwargs) -> Dict:
        """Run full virus scan / Quét virus đầy đủ"""
        self.logger.info("Đang bắt đầu quét virus đầy đủ...")
        
        if not paths:
            paths = [
                os.path.expanduser("~\\Desktop"),
                os.path.expanduser("~\\Documents"),
                os.path.expanduser("~\\Downloads"),
                os.environ.get("TEMP", ""),
            ]
        
        self._results = {
            "timestamp": self._create_result("full_scan")["timestamp"],
            "scanned_paths": paths,
            "scans": {}
        }
        
        self._log_progress(1, 3, "Đang quét file...")
        self._results["scans"]["file_scan"] = self._scan_directories(paths, deep=True)
        
        self._log_progress(2, 3, "Đang quét tiến trình bộ nhớ...")
        self._results["scans"]["memory_scan"] = self._scan_memory_processes()
        
        self._log_progress(3, 3, "Đang quét mục khởi động...")
        self._results["scans"]["startup_scan"] = self._scan_startup_items()
        
        self._results["summary"] = self._create_summary()
        
        self.logger.info("Quét virus hoàn tất")
        return self._results
    
    def quick_scan(self, **kwargs) -> Dict:
        """Run quick virus scan / Quét virus nhanh"""
        self.logger.info("Đang bắt đầu quét virus nhanh...")
        
        paths = [
            os.environ.get("TEMP", ""),
            os.path.expanduser("~\\Downloads"),
        ]
        
        self._results = {
            "timestamp": self._create_result("quick_scan")["timestamp"],
            "scans": {}
        }
        
        self._results["scans"]["file_scan"] = self._scan_directories(paths, deep=False)
        self._results["summary"] = self._create_summary()
        
        return self._results
    
    def scan_file(self, file_path: str, deep: bool = False) -> Dict:
        """Scan a single file"""
        result = {
            "path": file_path,
            "scanned_at": datetime.now().isoformat(),
            "status": "clean",
            "threats": [],
            "hashes": {},
            "risk_level": "safe"
        }
        
        try:
            path = Path(file_path)
            if not path.exists():
                result["status"] = "not_found"
                return result
            
            result["size"] = path.stat().st_size
            
            # Skip large files unless deep scan
            if result["size"] > 100 * 1024 * 1024 and not deep:
                result["status"] = "skipped_large"
                return result
            
            # Calculate hashes
            result["hashes"] = self._calculate_hashes(file_path)
            
            # 1. Signature check
            sig_match = self._check_signature(result["hashes"])
            if sig_match:
                result["threats"].append({
                    "type": "signature_match",
                    "severity": sig_match.get("severity", "high"),
                    "name": sig_match.get("name", "Unknown"),
                })
            
            # 2. Extension check
            if SuspiciousPatterns.is_ransomware_extension(path.name):
                result["threats"].append({
                    "type": "ransomware_extension",
                    "severity": "critical",
                    "name": "Possible Ransomware",
                })
            
            # 3. Heuristic scan
            ext = path.suffix.lower()
            if ext in SuspiciousPatterns.SUSPICIOUS_EXTENSIONS or deep:
                heuristic = self._heuristic_scan(file_path)
                result["threats"].extend(heuristic)
            
            # Determine status
            if result["threats"]:
                result["status"] = "infected"
                severities = [t.get("severity", "low") for t in result["threats"]]
                if "critical" in severities:
                    result["risk_level"] = "critical"
                elif "high" in severities:
                    result["risk_level"] = "high"
                else:
                    result["risk_level"] = "medium"
            
            self.files_scanned += 1
            
        except PermissionError:
            result["status"] = "access_denied"
        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)
        
        return result
    
    def _scan_directories(self, paths: List[str], deep: bool = False) -> Dict:
        """Scan directories for malware"""
        result = self._create_result("directory_scan")
        result["infected_files"] = []
        
        for base_path in paths:
            if not base_path or not os.path.exists(base_path):
                continue
            
            self.logger.debug(f"Scanning {base_path}...")
            
            try:
                for root, dirs, files in os.walk(base_path):
                    # Skip quarantine
                    if self.QUARANTINE_DIR in root:
                        continue
                    
                    # Limit depth for quick scan
                    depth = root[len(base_path):].count(os.sep)
                    if not deep and depth > 2:
                        continue
                    
                    for filename in files:
                        file_path = os.path.join(root, filename)
                        scan_result = self.scan_file(file_path, deep)
                        
                        if scan_result["status"] == "infected":
                            result["infected_files"].append(scan_result)
                            self.threats_found.append(scan_result)
                            
            except Exception as e:
                result["errors"].append(f"Error scanning {base_path}: {e}")
        
        result["files_scanned"] = self.files_scanned
        result["threats_found"] = len(result["infected_files"])
        
        return result
    
    def _scan_memory_processes(self) -> Dict:
        """Scan running processes"""
        result = self._create_result("memory_scan")
        
        success, stdout, stderr = self.sysinternals.run_tool("pslist", [], timeout=60)
        
        if not success:
            self._add_error(result, "pslist failed")
            return result
        
        for line in stdout.strip().split('\n')[2:]:
            parts = line.split()
            if len(parts) >= 2:
                process_name = parts[0].lower()
                
                # Check against suspicious process names
                for sus in SuspiciousPatterns.SUSPICIOUS_PROCESSES:
                    if sus in process_name:
                        self._add_finding(result, {
                            "name": parts[0],
                            "pid": parts[1] if len(parts) > 1 else "unknown",
                            "reason": f"Matches suspicious pattern: {sus}"
                        }, is_suspicious=True)
                        break
        
        return result
    
    def _scan_startup_items(self) -> Dict:
        """Scan startup items using autorunsc"""
        result = self._create_result("startup_scan")
        
        success, stdout, stderr = self.sysinternals.run_tool(
            "autorunsc", ["-a", "*", "-c", "-h"], timeout=120
        )
        
        if not success:
            self._add_error(result, "autorunsc failed")
            return result
        
        for line in stdout.strip().split('\n')[1:]:
            if not line.strip():
                continue
            
            line_lower = line.lower()
            suspicious_indicators = [
                'not verified', 'file not found', 'unsigned',
                'temp', 'appdata\\local\\temp'
            ]
            
            for indicator in suspicious_indicators:
                if indicator in line_lower:
                    self._add_finding(result, {
                        "entry": line[:200],
                        "reason": f"Contains: {indicator}"
                    }, is_suspicious=True)
                    break
        
        return result
    
    def _calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate file hashes"""
        hashes = {}
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                hashes["md5"] = hashlib.md5(content).hexdigest()
                hashes["sha256"] = hashlib.sha256(content).hexdigest()
        except Exception as e:
            hashes["error"] = str(e)
        return hashes
    
    def _check_signature(self, hashes: Dict) -> Optional[Dict]:
        """Check hashes against signature database"""
        md5 = hashes.get("md5", "")
        if md5 in self.KNOWN_SIGNATURES:
            return self.KNOWN_SIGNATURES[md5]
        return None
    
    def _heuristic_scan(self, file_path: str) -> List[Dict]:
        """Heuristic-based malware detection"""
        findings = []
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            
            # Check suspicious strings
            found_strings = []
            for pattern in self.SUSPICIOUS_STRINGS:
                if pattern.lower() in content.lower():
                    found_strings.append(pattern.decode('utf-8', errors='ignore'))
            
            if len(found_strings) >= 3:
                findings.append({
                    "type": "suspicious_strings",
                    "severity": "high" if len(found_strings) >= 5 else "medium",
                    "name": f"Found {len(found_strings)} suspicious patterns",
                })
            
            # Check PE file
            if content[:2] == b'MZ':
                pe_findings = self._analyze_pe(content)
                findings.extend(pe_findings)
                
        except Exception:
            pass
        
        return findings
    
    def _analyze_pe(self, content: bytes) -> List[Dict]:
        """Analyze PE executable"""
        findings = []
        
        # Check for packed sections
        for section in self.PACKED_SECTIONS:
            if section.encode() in content.lower():
                findings.append({
                    "type": "packed_executable",
                    "severity": "medium",
                    "name": f"Packed with {section}",
                })
        
        # Check entropy
        entropy = self._calculate_entropy(content)
        if entropy > 7.5:
            findings.append({
                "type": "high_entropy",
                "severity": "medium",
                "name": f"High entropy ({entropy:.2f}) - possibly packed",
            })
        
        return findings
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy"""
        if not data:
            return 0.0
        
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        
        entropy = 0.0
        length = len(data)
        for count in byte_counts:
            if count > 0:
                freq = count / length
                entropy -= freq * math.log2(freq)
        
        return entropy
    
    def quarantine_file(self, file_path: str, threat_info: Dict = None) -> Dict:
        """Move file to quarantine"""
        result = {
            "success": False,
            "original_path": file_path,
            "quarantine_path": None,
            "timestamp": datetime.now().isoformat(),
            "threat_info": threat_info,
        }
        
        try:
            source = Path(file_path)
            if not source.exists():
                result["error"] = "File not found"
                return result
            
            # Create quarantine filename
            file_hash = self._calculate_hashes(file_path).get("md5", "unknown")[:8]
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_name = f"{timestamp}_{file_hash}_{source.name}.quarantine"
            
            quarantine_file = self.quarantine_path / safe_name
            
            # Move file
            shutil.move(str(source), str(quarantine_file))
            
            # Remove execute permission
            try:
                os.chmod(str(quarantine_file), 0o000)
            except Exception:
                pass
            
            result["success"] = True
            result["quarantine_path"] = str(quarantine_file)
            
            # Log quarantine
            self._log_quarantine(result)
            
        except PermissionError:
            result["error"] = "Permission denied - run as Administrator"
        except Exception as e:
            result["error"] = str(e)
        
        return result
    
    def _log_quarantine(self, quarantine_result: Dict):
        """Log quarantined file"""
        log_file = self.quarantine_path / "quarantine_log.json"
        
        try:
            with open(log_file, 'r') as f:
                log_data = json.load(f)
        except Exception:
            log_data = {"quarantined_files": []}
        
        log_data["quarantined_files"].append(quarantine_result)
        log_data["last_updated"] = datetime.now().isoformat()
        
        with open(log_file, 'w') as f:
            json.dump(log_data, f, indent=2)
    
    def list_quarantine(self) -> List[Dict]:
        """List quarantined files"""
        log_file = self.quarantine_path / "quarantine_log.json"
        
        try:
            with open(log_file, 'r') as f:
                log_data = json.load(f)
            
            for entry in log_data.get("quarantined_files", []):
                q_path = Path(entry.get("quarantine_path", ""))
                entry["exists"] = q_path.exists()
            
            return log_data.get("quarantined_files", [])
        except Exception:
            return []
    
    def restore_file(self, quarantine_name: str, restore_path: str = None) -> Dict:
        """Restore file from quarantine"""
        result = {"success": False}
        
        quarantine_file = self.quarantine_path / quarantine_name
        if not quarantine_file.exists():
            result["error"] = "Quarantine file not found"
            return result
        
        # Find original path from log
        if not restore_path:
            for entry in self.list_quarantine():
                if quarantine_name in entry.get("quarantine_path", ""):
                    restore_path = entry.get("original_path")
                    break
        
        if not restore_path:
            result["error"] = "Cannot determine restore path"
            return result
        
        try:
            os.chmod(str(quarantine_file), 0o644)
            shutil.move(str(quarantine_file), restore_path)
            result["success"] = True
            result["restored_path"] = restore_path
        except Exception as e:
            result["error"] = str(e)
        
        return result
    
    def _create_summary(self) -> Dict:
        """Create scan summary"""
        infected = self._results.get("scans", {}).get("file_scan", {}).get("infected_files", [])
        
        return {
            "files_scanned": self.files_scanned,
            "threats_found": len(infected),
            "critical": sum(1 for f in infected if f.get("risk_level") == "critical"),
            "high": sum(1 for f in infected if f.get("risk_level") == "high"),
            "medium": sum(1 for f in infected if f.get("risk_level") == "medium"),
        }
