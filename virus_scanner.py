"""
Virus Scanner Module v1.0
Quét và nhận diện virus toàn diện với khả năng cách ly
"""

import os
import hashlib
import shutil
import json
import subprocess
import tempfile
import re
import struct
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import winreg


class VirusScanner:
    """Module quét virus toàn diện"""
    
    # Thư mục cách ly mặc định
    QUARANTINE_DIR = "quarantine"
    
    # Virus signatures database (MD5, SHA256)
    KNOWN_SIGNATURES = {
        # Test virus signatures (EICAR test file)
        "44d88612fea8a8f36de82e1278abb02f": {"name": "EICAR-Test-File", "severity": "test"},
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {"name": "EICAR-Test-File", "severity": "test"},
        
        # Common malware signatures (examples - real AV would have millions)
        "e99a18c428cb38d5f260853678922e03": {"name": "Trojan.Generic", "severity": "high"},
        "d41d8cd98f00b204e9800998ecf8427e": {"name": "Empty-File-Suspicious", "severity": "low"},
    }
    
    # Suspicious file patterns
    SUSPICIOUS_EXTENSIONS = [
        '.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse',
        '.ws', '.wsf', '.wsc', '.wsh', '.ps1', '.psm1', '.psd1', '.msi', '.msp',
        '.com', '.pif', '.application', '.gadget', '.msc', '.jar', '.hta'
    ]
    
    # Ransomware extensions
    RANSOMWARE_EXTENSIONS = [
        '.encrypted', '.locked', '.crypto', '.crypt', '.enc', '.crypted',
        '.locky', '.cerber', '.zepto', '.odin', '.thor', '.aesir',
        '.zzzzz', '.micro', '.xxx', '.ttt', '.mp3', '.vvv', '.ccc',
        '.abc', '.ecc', '.ezz', '.exx', '.xyz', '.aaa', '.zzz',
        '.wncry', '.wcry', '.wncryt', '.WNCRY', '.WCRY',
        '.petya', '.notpetya', '.goldeneye', '.mamba',
        '.dharma', '.wallet', '.onion', '.arena', '.java',
        '.STOP', '.djvu', '.rumba', '.puma', '.shadow'
    ]
    
    # Suspicious strings in files (heuristic detection)
    SUSPICIOUS_STRINGS = [
        # Keyloggers
        b'GetAsyncKeyState', b'SetWindowsHookEx', b'GetKeyState',
        b'keylogger', b'keystroke',
        
        # Process injection
        b'VirtualAllocEx', b'WriteProcessMemory', b'CreateRemoteThread',
        b'NtUnmapViewOfSection', b'ZwUnmapViewOfSection',
        
        # Privilege escalation
        b'SeDebugPrivilege', b'AdjustTokenPrivileges',
        
        # Anti-analysis
        b'IsDebuggerPresent', b'CheckRemoteDebuggerPresent',
        b'NtQueryInformationProcess', b'OutputDebugString',
        
        # Network (C2)
        b'WinHttpOpen', b'InternetOpen', b'URLDownloadToFile',
        b'socket', b'connect', b'recv', b'send',
        
        # Persistence
        b'RegSetValueEx', b'CreateService', b'ChangeServiceConfig',
        b'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
        
        # Ransomware indicators
        b'CryptEncrypt', b'CryptDecrypt', b'CryptGenKey',
        b'bitcoin', b'ransom', b'decrypt', b'your files',
        
        # Shell commands
        b'cmd.exe', b'powershell', b'wscript', b'cscript',
        b'-ExecutionPolicy Bypass', b'-EncodedCommand',
        
        # Credential theft
        b'mimikatz', b'sekurlsa', b'lsadump', b'credential',
        b'password', b'login', b'chrome\\User Data',
    ]
    
    # PE file suspicious characteristics
    PE_SUSPICIOUS_SECTIONS = ['.upx', '.aspack', '.petite', '.mpress', '.vmp']
    
    def __init__(self, sysinternals_path: str = "SysinternalsSuite"):
        """Khởi tạo virus scanner"""
        self.sysinternals_path = Path(sysinternals_path)
        self.quarantine_path = Path(self.QUARANTINE_DIR)
        self.scan_results = {}
        self.threats_found = []
        self.files_scanned = 0
        self.files_quarantined = 0
        
        # Tạo thư mục cách ly
        self._setup_quarantine()
        
        # Load custom signatures nếu có
        self._load_custom_signatures()
    
    def _setup_quarantine(self):
        """Thiết lập thư mục cách ly"""
        if not self.quarantine_path.exists():
            self.quarantine_path.mkdir(parents=True)
            
        # Tạo file metadata
        metadata_file = self.quarantine_path / "quarantine_log.json"
        if not metadata_file.exists():
            with open(metadata_file, 'w') as f:
                json.dump({"quarantined_files": [], "created": datetime.now().isoformat()}, f)
    
    def _load_custom_signatures(self):
        """Load custom virus signatures từ file"""
        sig_file = Path("virus_signatures.json")
        if sig_file.exists():
            try:
                with open(sig_file, 'r') as f:
                    custom_sigs = json.load(f)
                    self.KNOWN_SIGNATURES.update(custom_sigs)
            except:
                pass

    def calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Tính hash của file"""
        hashes = {"md5": "", "sha256": "", "sha1": ""}
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                hashes["md5"] = hashlib.md5(content).hexdigest()
                hashes["sha256"] = hashlib.sha256(content).hexdigest()
                hashes["sha1"] = hashlib.sha1(content).hexdigest()
        except Exception as e:
            hashes["error"] = str(e)
        return hashes
    
    def check_signature(self, file_path: str) -> Optional[Dict]:
        """Kiểm tra file với database signatures"""
        hashes = self.calculate_hashes(file_path)
        
        # Check MD5
        if hashes.get("md5") in self.KNOWN_SIGNATURES:
            return {
                "match_type": "md5",
                "hash": hashes["md5"],
                **self.KNOWN_SIGNATURES[hashes["md5"]]
            }
        
        # Check SHA256
        if hashes.get("sha256") in self.KNOWN_SIGNATURES:
            return {
                "match_type": "sha256",
                "hash": hashes["sha256"],
                **self.KNOWN_SIGNATURES[hashes["sha256"]]
            }
        
        return None
    
    def heuristic_scan(self, file_path: str) -> List[Dict]:
        """Quét heuristic - phát hiện dựa trên hành vi đáng ngờ"""
        findings = []
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                
            # Kiểm tra suspicious strings
            suspicious_found = []
            for pattern in self.SUSPICIOUS_STRINGS:
                if pattern.lower() in content.lower():
                    suspicious_found.append(pattern.decode('utf-8', errors='ignore'))
            
            if len(suspicious_found) >= 3:
                findings.append({
                    "type": "suspicious_strings",
                    "severity": "high" if len(suspicious_found) >= 5 else "medium",
                    "details": f"Found {len(suspicious_found)} suspicious patterns",
                    "patterns": suspicious_found[:10]  # Limit to 10
                })
            
            # Kiểm tra PE file
            if content[:2] == b'MZ':
                pe_findings = self._analyze_pe(content, file_path)
                findings.extend(pe_findings)
            
            # Kiểm tra script files
            ext = Path(file_path).suffix.lower()
            if ext in ['.ps1', '.bat', '.cmd', '.vbs', '.js']:
                script_findings = self._analyze_script(content, ext)
                findings.extend(script_findings)
                
        except Exception as e:
            findings.append({
                "type": "scan_error",
                "severity": "info",
                "details": str(e)
            })
        
        return findings
    
    def _analyze_pe(self, content: bytes, file_path: str) -> List[Dict]:
        """Phân tích PE file"""
        findings = []
        
        try:
            # Check for packed/encrypted sections
            for section in self.PE_SUSPICIOUS_SECTIONS:
                if section.encode() in content.lower():
                    findings.append({
                        "type": "packed_executable",
                        "severity": "medium",
                        "details": f"Packed with {section}"
                    })
            
            # Check entropy (high entropy = possibly encrypted/packed)
            entropy = self._calculate_entropy(content)
            if entropy > 7.5:
                findings.append({
                    "type": "high_entropy",
                    "severity": "medium",
                    "details": f"High entropy ({entropy:.2f}) - possibly packed/encrypted"
                })
            
            # Check for suspicious imports
            suspicious_imports = [
                b'VirtualAlloc', b'VirtualProtect', b'LoadLibrary',
                b'GetProcAddress', b'CreateThread', b'ShellExecute'
            ]
            import_count = sum(1 for imp in suspicious_imports if imp in content)
            if import_count >= 4:
                findings.append({
                    "type": "suspicious_imports",
                    "severity": "medium",
                    "details": f"Found {import_count} suspicious API imports"
                })
                
        except Exception:
            pass
        
        return findings
    
    def _analyze_script(self, content: bytes, ext: str) -> List[Dict]:
        """Phân tích script files"""
        findings = []
        text = content.decode('utf-8', errors='ignore').lower()
        
        # PowerShell suspicious patterns
        if ext == '.ps1':
            ps_suspicious = [
                'invoke-expression', 'iex', 'downloadstring', 'downloadfile',
                'webclient', 'bypass', 'hidden', 'encodedcommand',
                'frombase64string', 'decompress', 'gzipstream'
            ]
            found = [p for p in ps_suspicious if p in text]
            if len(found) >= 2:
                findings.append({
                    "type": "suspicious_powershell",
                    "severity": "high",
                    "details": f"Suspicious PowerShell patterns: {', '.join(found)}"
                })
        
        # Batch/CMD suspicious patterns
        if ext in ['.bat', '.cmd']:
            batch_suspicious = [
                'reg add', 'reg delete', 'schtasks', 'net user',
                'net localgroup', 'attrib +h', 'del /f', 'format'
            ]
            found = [p for p in batch_suspicious if p in text]
            if len(found) >= 2:
                findings.append({
                    "type": "suspicious_batch",
                    "severity": "high",
                    "details": f"Suspicious batch commands: {', '.join(found)}"
                })
        
        # VBScript suspicious patterns
        if ext == '.vbs':
            vbs_suspicious = [
                'wscript.shell', 'scripting.filesystemobject',
                'adodb.stream', 'msxml2.xmlhttp', 'shell.application'
            ]
            found = [p for p in vbs_suspicious if p in text]
            if len(found) >= 2:
                findings.append({
                    "type": "suspicious_vbscript",
                    "severity": "high",
                    "details": f"Suspicious VBScript objects: {', '.join(found)}"
                })
        
        return findings
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Tính entropy của data"""
        if not data:
            return 0.0
        
        import math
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

    def scan_file(self, file_path: str, deep_scan: bool = False) -> Dict:
        """Quét một file"""
        result = {
            "path": file_path,
            "scanned_at": datetime.now().isoformat(),
            "status": "clean",
            "threats": [],
            "hashes": {},
            "size": 0,
            "risk_level": "safe"
        }
        
        try:
            path = Path(file_path)
            if not path.exists():
                result["status"] = "not_found"
                return result
            
            result["size"] = path.stat().st_size
            result["hashes"] = self.calculate_hashes(file_path)
            
            # Skip very large files (>100MB) unless deep scan
            if result["size"] > 100 * 1024 * 1024 and not deep_scan:
                result["status"] = "skipped_large"
                return result
            
            # 1. Signature-based detection
            sig_match = self.check_signature(file_path)
            if sig_match:
                result["threats"].append({
                    "type": "signature_match",
                    "severity": sig_match.get("severity", "high"),
                    "name": sig_match.get("name", "Unknown"),
                    "details": sig_match
                })
            
            # 2. Extension check
            ext = path.suffix.lower()
            if ext in self.RANSOMWARE_EXTENSIONS:
                result["threats"].append({
                    "type": "ransomware_extension",
                    "severity": "critical",
                    "name": "Possible Ransomware",
                    "details": f"File has ransomware extension: {ext}"
                })
            
            # 3. Heuristic scan
            if ext in self.SUSPICIOUS_EXTENSIONS or deep_scan:
                heuristic_results = self.heuristic_scan(file_path)
                for finding in heuristic_results:
                    if finding.get("severity") in ["high", "critical"]:
                        result["threats"].append({
                            "type": finding["type"],
                            "severity": finding["severity"],
                            "name": f"Heuristic: {finding['type']}",
                            "details": finding.get("details", "")
                        })
            
            # 4. Sigcheck verification (if available)
            if deep_scan:
                sigcheck_result = self._run_sigcheck(file_path)
                if sigcheck_result.get("unsigned") or sigcheck_result.get("invalid_signature"):
                    result["threats"].append({
                        "type": "unsigned_executable",
                        "severity": "medium",
                        "name": "Unsigned/Invalid Signature",
                        "details": sigcheck_result
                    })
            
            # Determine overall status
            if result["threats"]:
                result["status"] = "infected"
                severities = [t.get("severity", "low") for t in result["threats"]]
                if "critical" in severities:
                    result["risk_level"] = "critical"
                elif "high" in severities:
                    result["risk_level"] = "high"
                elif "medium" in severities:
                    result["risk_level"] = "medium"
                else:
                    result["risk_level"] = "low"
            
            self.files_scanned += 1
            
        except PermissionError:
            result["status"] = "access_denied"
        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)
        
        return result
    
    def _run_sigcheck(self, file_path: str) -> Dict:
        """Chạy sigcheck để verify digital signature"""
        result = {"verified": False, "unsigned": False, "invalid_signature": False}
        
        sigcheck = self.sysinternals_path / "sigcheck64.exe"
        if not sigcheck.exists():
            sigcheck = self.sysinternals_path / "sigcheck.exe"
        
        if not sigcheck.exists():
            return result
        
        try:
            proc = subprocess.run(
                [str(sigcheck), "-accepteula", "-nobanner", file_path],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            output = proc.stdout.lower()
            if "unsigned" in output:
                result["unsigned"] = True
            elif "verified" in output and "signed" in output:
                result["verified"] = True
            else:
                result["invalid_signature"] = True
                
        except Exception:
            pass
        
        return result
    
    def scan_directory(self, directory: str, recursive: bool = True, 
                       deep_scan: bool = False, callback=None) -> Dict:
        """Quét toàn bộ thư mục"""
        results = {
            "directory": directory,
            "scan_start": datetime.now().isoformat(),
            "scan_end": None,
            "total_files": 0,
            "files_scanned": 0,
            "threats_found": 0,
            "infected_files": [],
            "errors": [],
            "summary": {}
        }
        
        try:
            path = Path(directory)
            if not path.exists():
                results["errors"].append(f"Directory not found: {directory}")
                return results
            
            # Collect files
            if recursive:
                files = list(path.rglob("*"))
            else:
                files = list(path.glob("*"))
            
            files = [f for f in files if f.is_file()]
            results["total_files"] = len(files)
            
            # Scan each file
            for i, file_path in enumerate(files):
                try:
                    # Skip quarantine directory
                    if self.QUARANTINE_DIR in str(file_path):
                        continue
                    
                    scan_result = self.scan_file(str(file_path), deep_scan)
                    results["files_scanned"] += 1
                    
                    if scan_result["status"] == "infected":
                        results["threats_found"] += len(scan_result["threats"])
                        results["infected_files"].append(scan_result)
                        self.threats_found.append(scan_result)
                    
                    # Callback for progress
                    if callback:
                        callback(i + 1, len(files), str(file_path), scan_result)
                        
                except Exception as e:
                    results["errors"].append(f"{file_path}: {str(e)}")
            
            results["scan_end"] = datetime.now().isoformat()
            
            # Summary
            results["summary"] = {
                "clean": results["files_scanned"] - len(results["infected_files"]),
                "infected": len(results["infected_files"]),
                "critical": sum(1 for f in results["infected_files"] if f.get("risk_level") == "critical"),
                "high": sum(1 for f in results["infected_files"] if f.get("risk_level") == "high"),
                "medium": sum(1 for f in results["infected_files"] if f.get("risk_level") == "medium"),
                "low": sum(1 for f in results["infected_files"] if f.get("risk_level") == "low")
            }
            
        except Exception as e:
            results["errors"].append(str(e))
        
        return results

    def quarantine_file(self, file_path: str, threat_info: Dict = None) -> Dict:
        """Cách ly file nghi ngờ"""
        result = {
            "success": False,
            "original_path": file_path,
            "quarantine_path": None,
            "timestamp": datetime.now().isoformat(),
            "threat_info": threat_info,
            "error": None
        }
        
        try:
            source = Path(file_path)
            if not source.exists():
                result["error"] = "File not found"
                return result
            
            # Tạo tên file trong quarantine (thêm timestamp và hash)
            file_hash = self.calculate_hashes(file_path).get("md5", "unknown")[:8]
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_name = f"{timestamp}_{file_hash}_{source.name}.quarantine"
            
            quarantine_file = self.quarantine_path / safe_name
            
            # Di chuyển file vào quarantine
            shutil.move(str(source), str(quarantine_file))
            
            # Đổi permissions để ngăn thực thi
            try:
                os.chmod(str(quarantine_file), 0o000)
            except:
                pass
            
            result["success"] = True
            result["quarantine_path"] = str(quarantine_file)
            self.files_quarantined += 1
            
            # Ghi log
            self._log_quarantine(result)
            
        except PermissionError:
            result["error"] = "Permission denied - run as Administrator"
        except Exception as e:
            result["error"] = str(e)
        
        return result
    
    def _log_quarantine(self, quarantine_result: Dict):
        """Ghi log file đã cách ly"""
        log_file = self.quarantine_path / "quarantine_log.json"
        
        try:
            with open(log_file, 'r') as f:
                log_data = json.load(f)
        except:
            log_data = {"quarantined_files": []}
        
        log_data["quarantined_files"].append(quarantine_result)
        log_data["last_updated"] = datetime.now().isoformat()
        
        with open(log_file, 'w') as f:
            json.dump(log_data, f, indent=2)
    
    def restore_file(self, quarantine_name: str, restore_path: str = None) -> Dict:
        """Khôi phục file từ quarantine"""
        result = {
            "success": False,
            "quarantine_path": None,
            "restored_path": None,
            "error": None
        }
        
        try:
            quarantine_file = self.quarantine_path / quarantine_name
            if not quarantine_file.exists():
                result["error"] = "Quarantine file not found"
                return result
            
            result["quarantine_path"] = str(quarantine_file)
            
            # Tìm original path từ log
            if not restore_path:
                log_file = self.quarantine_path / "quarantine_log.json"
                with open(log_file, 'r') as f:
                    log_data = json.load(f)
                
                for entry in log_data.get("quarantined_files", []):
                    if quarantine_name in entry.get("quarantine_path", ""):
                        restore_path = entry.get("original_path")
                        break
            
            if not restore_path:
                result["error"] = "Cannot determine restore path"
                return result
            
            # Khôi phục permissions
            try:
                os.chmod(str(quarantine_file), 0o644)
            except:
                pass
            
            # Di chuyển file về vị trí cũ
            shutil.move(str(quarantine_file), restore_path)
            
            result["success"] = True
            result["restored_path"] = restore_path
            
        except Exception as e:
            result["error"] = str(e)
        
        return result
    
    def delete_quarantined(self, quarantine_name: str) -> Dict:
        """Xóa vĩnh viễn file trong quarantine"""
        result = {
            "success": False,
            "file": quarantine_name,
            "error": None
        }
        
        try:
            quarantine_file = self.quarantine_path / quarantine_name
            if not quarantine_file.exists():
                result["error"] = "File not found in quarantine"
                return result
            
            # Khôi phục permissions trước khi xóa
            try:
                os.chmod(str(quarantine_file), 0o644)
            except:
                pass
            
            os.remove(str(quarantine_file))
            result["success"] = True
            
        except Exception as e:
            result["error"] = str(e)
        
        return result
    
    def list_quarantine(self) -> List[Dict]:
        """Liệt kê các file trong quarantine"""
        files = []
        
        try:
            log_file = self.quarantine_path / "quarantine_log.json"
            if log_file.exists():
                with open(log_file, 'r') as f:
                    log_data = json.load(f)
                
                for entry in log_data.get("quarantined_files", []):
                    q_path = Path(entry.get("quarantine_path", ""))
                    entry["exists"] = q_path.exists()
                    files.append(entry)
        except:
            pass
        
        return files
    
    def scan_memory_processes(self) -> Dict:
        """Quét các process đang chạy trong memory"""
        results = {
            "timestamp": datetime.now().isoformat(),
            "processes_scanned": 0,
            "suspicious_processes": [],
            "errors": []
        }
        
        # Sử dụng pslist từ Sysinternals
        pslist = self.sysinternals_path / "pslist64.exe"
        if not pslist.exists():
            pslist = self.sysinternals_path / "pslist.exe"
        
        if not pslist.exists():
            results["errors"].append("pslist not found")
            return results
        
        try:
            proc = subprocess.run(
                [str(pslist), "-accepteula", "-nobanner"],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            # Parse output
            lines = proc.stdout.strip().split('\n')
            for line in lines[2:]:  # Skip header
                parts = line.split()
                if len(parts) >= 2:
                    process_name = parts[0].lower()
                    results["processes_scanned"] += 1
                    
                    # Check against suspicious process names
                    suspicious_names = [
                        'mimikatz', 'pwdump', 'procdump', 'lazagne',
                        'keylogger', 'rat', 'backdoor', 'trojan',
                        'cryptominer', 'xmrig', 'minergate'
                    ]
                    
                    for sus in suspicious_names:
                        if sus in process_name:
                            results["suspicious_processes"].append({
                                "name": parts[0],
                                "pid": parts[1] if len(parts) > 1 else "unknown",
                                "reason": f"Matches suspicious pattern: {sus}"
                            })
                            break
                    
        except Exception as e:
            results["errors"].append(str(e))
        
        return results
    
    def scan_startup_items(self) -> Dict:
        """Quét các startup items"""
        results = {
            "timestamp": datetime.now().isoformat(),
            "items_scanned": 0,
            "suspicious_items": [],
            "errors": []
        }
        
        # Sử dụng autorunsc từ Sysinternals
        autorunsc = self.sysinternals_path / "autorunsc64.exe"
        if not autorunsc.exists():
            autorunsc = self.sysinternals_path / "autorunsc.exe"
        
        if not autorunsc.exists():
            results["errors"].append("autorunsc not found")
            return results
        
        try:
            proc = subprocess.run(
                [str(autorunsc), "-accepteula", "-nobanner", "-a", "*", "-c", "-h"],
                capture_output=True,
                text=True,
                timeout=120
            )
            
            lines = proc.stdout.strip().split('\n')
            for line in lines[1:]:  # Skip header
                if not line.strip():
                    continue
                
                results["items_scanned"] += 1
                
                # Check for suspicious indicators
                line_lower = line.lower()
                suspicious_indicators = [
                    'not verified', 'file not found', 'unsigned',
                    'temp', 'appdata\\local\\temp', 'suspicious'
                ]
                
                for indicator in suspicious_indicators:
                    if indicator in line_lower:
                        results["suspicious_items"].append({
                            "entry": line[:200],  # Truncate
                            "reason": f"Contains: {indicator}"
                        })
                        break
                        
        except Exception as e:
            results["errors"].append(str(e))
        
        return results

    def full_system_scan(self, callback=None) -> Dict:
        """Quét toàn bộ hệ thống"""
        results = {
            "scan_type": "full_system",
            "scan_start": datetime.now().isoformat(),
            "scan_end": None,
            "system_drives": [],
            "memory_scan": {},
            "startup_scan": {},
            "total_threats": 0,
            "all_infected_files": [],
            "summary": {}
        }
        
        # 1. Quét memory processes
        if callback:
            callback("status", "Scanning memory processes...")
        results["memory_scan"] = self.scan_memory_processes()
        
        # 2. Quét startup items
        if callback:
            callback("status", "Scanning startup items...")
        results["startup_scan"] = self.scan_startup_items()
        
        # 3. Quét các ổ đĩa
        import string
        drives = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
        
        for drive in drives:
            if callback:
                callback("status", f"Scanning drive {drive}...")
            
            # Quét các thư mục quan trọng
            important_dirs = [
                os.path.join(drive, "Windows", "System32"),
                os.path.join(drive, "Windows", "SysWOW64"),
                os.path.join(drive, "Program Files"),
                os.path.join(drive, "Program Files (x86)"),
                os.path.join(drive, "Users"),
                os.path.join(drive, "ProgramData"),
            ]
            
            drive_result = {
                "drive": drive,
                "directories_scanned": [],
                "threats_found": 0,
                "infected_files": []
            }
            
            for dir_path in important_dirs:
                if os.path.exists(dir_path):
                    try:
                        dir_scan = self.scan_directory(
                            dir_path, 
                            recursive=True, 
                            deep_scan=False,
                            callback=callback
                        )
                        drive_result["directories_scanned"].append(dir_path)
                        drive_result["threats_found"] += dir_scan.get("threats_found", 0)
                        drive_result["infected_files"].extend(dir_scan.get("infected_files", []))
                    except:
                        pass
            
            results["system_drives"].append(drive_result)
            results["all_infected_files"].extend(drive_result["infected_files"])
        
        results["scan_end"] = datetime.now().isoformat()
        results["total_threats"] = len(results["all_infected_files"])
        
        # Summary
        results["summary"] = {
            "total_infected_files": len(results["all_infected_files"]),
            "suspicious_processes": len(results["memory_scan"].get("suspicious_processes", [])),
            "suspicious_startup": len(results["startup_scan"].get("suspicious_items", [])),
            "critical_threats": sum(1 for f in results["all_infected_files"] if f.get("risk_level") == "critical"),
            "high_threats": sum(1 for f in results["all_infected_files"] if f.get("risk_level") == "high")
        }
        
        return results
    
    def quick_scan(self, callback=None) -> Dict:
        """Quét nhanh các vị trí quan trọng"""
        results = {
            "scan_type": "quick",
            "scan_start": datetime.now().isoformat(),
            "scan_end": None,
            "locations_scanned": [],
            "total_threats": 0,
            "infected_files": [],
            "summary": {}
        }
        
        # Các vị trí cần quét nhanh
        user_profile = os.environ.get("USERPROFILE", "")
        quick_locations = [
            os.path.join(user_profile, "Downloads"),
            os.path.join(user_profile, "Desktop"),
            os.path.join(user_profile, "Documents"),
            os.path.join(user_profile, "AppData", "Local", "Temp"),
            os.path.join(user_profile, "AppData", "Roaming"),
            os.environ.get("TEMP", ""),
            os.environ.get("TMP", ""),
            "C:\\Windows\\Temp",
        ]
        
        for location in quick_locations:
            if location and os.path.exists(location):
                if callback:
                    callback("status", f"Scanning {location}...")
                
                try:
                    scan_result = self.scan_directory(
                        location,
                        recursive=True,
                        deep_scan=False,
                        callback=callback
                    )
                    results["locations_scanned"].append(location)
                    results["infected_files"].extend(scan_result.get("infected_files", []))
                except:
                    pass
        
        results["scan_end"] = datetime.now().isoformat()
        results["total_threats"] = len(results["infected_files"])
        
        results["summary"] = {
            "locations_scanned": len(results["locations_scanned"]),
            "total_infected": len(results["infected_files"]),
            "critical": sum(1 for f in results["infected_files"] if f.get("risk_level") == "critical"),
            "high": sum(1 for f in results["infected_files"] if f.get("risk_level") == "high")
        }
        
        return results
    
    def auto_quarantine_threats(self, scan_results: Dict, min_severity: str = "high") -> Dict:
        """Tự động cách ly các threats theo severity"""
        severity_order = ["low", "medium", "high", "critical"]
        min_index = severity_order.index(min_severity)
        
        quarantine_results = {
            "timestamp": datetime.now().isoformat(),
            "files_processed": 0,
            "files_quarantined": 0,
            "files_failed": 0,
            "details": []
        }
        
        infected_files = scan_results.get("infected_files", []) or scan_results.get("all_infected_files", [])
        
        for file_info in infected_files:
            risk_level = file_info.get("risk_level", "low")
            if severity_order.index(risk_level) >= min_index:
                quarantine_results["files_processed"] += 1
                
                result = self.quarantine_file(
                    file_info["path"],
                    threat_info=file_info.get("threats", [])
                )
                
                if result["success"]:
                    quarantine_results["files_quarantined"] += 1
                else:
                    quarantine_results["files_failed"] += 1
                
                quarantine_results["details"].append(result)
        
        return quarantine_results


# Standalone functions for testing
def create_eicar_test_file(path: str = "eicar_test.com"):
    """Tạo EICAR test file để test antivirus"""
    # EICAR test string - harmless but detected by all AV
    eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    with open(path, 'w') as f:
        f.write(eicar)
    return path


if __name__ == "__main__":
    # Test
    scanner = VirusScanner()
    
    print("=== Virus Scanner Test ===")
    print(f"Quarantine directory: {scanner.quarantine_path}")
    
    # Quick scan current directory
    print("\nRunning quick scan on current directory...")
    results = scanner.scan_directory(".", recursive=False)
    
    print(f"Files scanned: {results['files_scanned']}")
    print(f"Threats found: {results['threats_found']}")
    
    if results['infected_files']:
        print("\nInfected files:")
        for f in results['infected_files']:
            print(f"  - {f['path']}: {f['risk_level']}")
