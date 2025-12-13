"""
Disk Analyzer - Detect ransomware, hidden files, suspicious files
"""

import os
import hashlib
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from .base import BaseAnalyzer, SuspiciousPatterns


class DiskAnalyzer(BaseAnalyzer):
    """Disk security analyzer"""
    
    ANALYZER_NAME = "disk"
    ANALYZER_DESCRIPTION = "Disk and file system analyzer"
    
    # Ransom note patterns
    RANSOM_NOTE_PATTERNS = [
        "how to decrypt", "decrypt", "readme", "recover",
        "restore", "instruction", "_how_recover", "your files"
    ]
    
    # Ransom note keywords in content
    RANSOM_KEYWORDS = [
        "bitcoin", "decrypt", "ransom", "payment",
        "crypto", "wallet", "tor", ".onion"
    ]
    
    def full_scan(self, paths: List[str] = None, **kwargs) -> Dict:
        """Run full disk scan / Quét ổ đĩa đầy đủ"""
        self.logger.info("Đang bắt đầu quét ổ đĩa đầy đủ...")
        
        if not paths:
            paths = [os.path.expanduser("~")]
        
        self._results = {
            "timestamp": self._create_result("full_scan")["timestamp"],
            "scanned_paths": paths,
            "scans": {}
        }
        
        self._log_progress(1, 5, "Đang phân tích dung lượng ổ đĩa...")
        self._results["scans"]["disk_usage"] = self._scan_disk_usage(paths[0])
        
        self._log_progress(2, 5, "Đang quét Alternate Data Streams...")
        self._results["scans"]["ads"] = self._scan_ads(paths[0])
        
        self._log_progress(3, 5, "Đang quét dấu hiệu ransomware...")
        self._results["scans"]["ransomware"] = self._scan_ransomware(paths)
        
        self._log_progress(4, 5, "Đang tìm file mới sửa đổi...")
        self._results["scans"]["recent_files"] = self._scan_recent_files(paths[0])
        
        self._log_progress(5, 5, "Đang kiểm tra vị trí đáng ngờ...")
        self._results["scans"]["suspicious_locations"] = self._scan_suspicious_locations()
        
        # Overall assessment
        self._results["critical_indicators"] = self._assess_critical()
        
        self.logger.info("Quét ổ đĩa hoàn tất")
        return self._results
    
    def quick_scan(self, paths: List[str] = None, **kwargs) -> Dict:
        """Run quick disk scan / Quét ổ đĩa nhanh"""
        self.logger.info("Đang bắt đầu quét ổ đĩa nhanh...")
        
        if not paths:
            paths = [os.path.expanduser("~")]
        
        self._results = {
            "timestamp": self._create_result("quick_scan")["timestamp"],
            "scans": {}
        }
        
        self._results["scans"]["ransomware"] = self._scan_ransomware(paths)
        self._results["scans"]["recent_files"] = self._scan_recent_files(paths[0], hours=12)
        
        return self._results
    
    def _scan_disk_usage(self, path: str) -> Dict:
        """Analyze disk usage using du"""
        result = self._create_result("du")
        
        success, stdout, stderr = self.sysinternals.run_tool(
            "du", ["-l", "1", "-v", path], timeout=120
        )
        
        if not success:
            self._add_error(result, stderr or "du tool failed")
            return result
        
        for line in stdout.strip().split('\n'):
            if path in line and "Files:" in line:
                parts = line.split()
                if len(parts) >= 4:
                    dir_info = {
                        "path": ' '.join(parts[3:]),
                        "size": parts[0],
                        "files": parts[1]
                    }
                    
                    try:
                        size_bytes = int(parts[0].replace(',', ''))
                        if size_bytes > 1_000_000_000:  # > 1GB
                            dir_info["note"] = "Large directory"
                            self._add_finding(result, dir_info, is_suspicious=False)
                    except ValueError:
                        pass
        
        result["raw_output"] = stdout
        return result
    
    def _scan_ads(self, path: str) -> Dict:
        """Find Alternate Data Streams"""
        result = self._create_result("streams")
        
        success, stdout, stderr = self.sysinternals.run_tool(
            "streams", ["-s", path], timeout=180
        )
        
        if not success:
            self._add_error(result, stderr or "streams tool failed")
            return result
        
        for line in stdout.strip().split('\n'):
            if ':' in line and not line.startswith('Streams'):
                parts = line.split(':')
                if len(parts) >= 3:
                    stream = {
                        "file": parts[0].strip(),
                        "stream": parts[1].strip(),
                        "size": parts[2].strip() if len(parts) > 2 else ""
                    }
                    
                    # Zone.Identifier is normal, others may be suspicious
                    is_suspicious = stream["stream"] != "Zone.Identifier"
                    self._add_finding(result, stream, is_suspicious)
        
        result["raw_output"] = stdout
        return result
    
    def _scan_ransomware(self, paths: List[str]) -> Dict:
        """Scan for ransomware indicators"""
        result = self._create_result("ransomware")
        result["risk_level"] = "LOW"
        
        for base_path in paths:
            if not os.path.exists(base_path):
                continue
            
            self.logger.debug(f"Scanning {base_path} for ransomware...")
            
            try:
                for root, dirs, files in os.walk(base_path):
                    # Limit depth
                    depth = root[len(base_path):].count(os.sep)
                    if depth > 3:
                        continue
                    
                    for filename in files:
                        file_path = os.path.join(root, filename)
                        file_lower = filename.lower()
                        
                        # Check ransomware extensions
                        if SuspiciousPatterns.is_ransomware_extension(filename):
                            self._add_finding(result, {
                                "path": file_path,
                                "type": "encrypted_file",
                                "severity": "critical"
                            }, is_suspicious=True)
                            result["risk_level"] = "CRITICAL"
                        
                        # Check for ransom notes
                        if any(p in file_lower for p in self.RANSOM_NOTE_PATTERNS):
                            if file_lower.endswith(('.txt', '.html', '.htm')):
                                note_info = self._check_ransom_note(file_path)
                                if note_info:
                                    self._add_finding(result, note_info, is_suspicious=True)
                                    result["risk_level"] = "CRITICAL"
                                    
            except PermissionError:
                continue
            except Exception as e:
                result["errors"].append(f"Error scanning {base_path}: {e}")
        
        if result["risk_level"] == "CRITICAL":
            result["warning"] = "POSSIBLE RANSOMWARE INFECTION DETECTED!"
        
        return result
    
    def _check_ransom_note(self, file_path: str) -> Optional[Dict]:
        """Check if file is a ransom note"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(500)
            
            if any(kw in content.lower() for kw in self.RANSOM_KEYWORDS):
                return {
                    "path": file_path,
                    "type": "ransom_note",
                    "severity": "critical",
                    "content_preview": content[:200]
                }
        except Exception:
            pass
        return None
    
    def _scan_recent_files(self, path: str, hours: int = 24) -> Dict:
        """Find recently modified files"""
        result = self._create_result("recent_files")
        result["hours"] = hours
        result["mass_modification"] = False
        
        threshold = datetime.now() - timedelta(hours=hours)
        file_count = 0
        
        try:
            for root, dirs, files in os.walk(path):
                depth = root[len(path):].count(os.sep)
                if depth > 2:
                    continue
                
                for filename in files:
                    try:
                        file_path = os.path.join(root, filename)
                        mtime = datetime.fromtimestamp(os.path.getmtime(file_path))
                        
                        if mtime > threshold:
                            file_count += 1
                            if len(result["findings"]) < 100:
                                self._add_finding(result, {
                                    "path": file_path,
                                    "modified": mtime.isoformat(),
                                    "size": os.path.getsize(file_path)
                                })
                    except Exception:
                        continue
            
            result["total_recent_files"] = file_count
            
            # Mass modification = ransomware indicator
            if file_count > 100:
                result["mass_modification"] = True
                result["warning"] = f"{file_count} files modified - possible ransomware!"
                result["severity"] = "critical"
                
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_suspicious_locations(self) -> Dict:
        """Check suspicious file locations for executables"""
        result = self._create_result("suspicious_locations")
        
        locations = [
            os.environ.get("TEMP", ""),
            os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "Local", "Temp"),
            r"C:\Users\Public",
            os.environ.get("PROGRAMDATA", ""),
        ]
        
        for location in locations:
            if not location or not os.path.exists(location):
                continue
            
            try:
                for item in os.listdir(location):
                    item_path = os.path.join(location, item)
                    
                    if os.path.isfile(item_path):
                        ext = os.path.splitext(item)[1].lower()
                        if ext in SuspiciousPatterns.SUSPICIOUS_EXTENSIONS:
                            self._add_finding(result, {
                                "path": item_path,
                                "location": location,
                                "type": ext,
                                "size": os.path.getsize(item_path),
                                "reason": f"Executable in suspicious location"
                            }, is_suspicious=True)
                            
            except PermissionError:
                continue
            except Exception as e:
                result["errors"].append(str(e))
        
        return result
    
    def _assess_critical(self) -> List[str]:
        """Assess critical indicators from all scans"""
        indicators = []
        
        scans = self._results.get("scans", {})
        
        if scans.get("ransomware", {}).get("risk_level") == "CRITICAL":
            indicators.append("Ransomware indicators detected")
        
        if scans.get("recent_files", {}).get("mass_modification"):
            indicators.append("Mass file modification detected")
        
        ads_suspicious = len(scans.get("ads", {}).get("suspicious", []))
        if ads_suspicious > 10:
            indicators.append(f"Multiple suspicious ADS found ({ads_suspicious})")
        
        return indicators
    
    def calculate_file_hash(self, file_path: str) -> Dict[str, str]:
        """Calculate file hashes"""
        hashes = {"md5": "", "sha256": ""}
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                hashes["md5"] = hashlib.md5(content).hexdigest()
                hashes["sha256"] = hashlib.sha256(content).hexdigest()
        except Exception as e:
            hashes["error"] = str(e)
        
        return hashes
