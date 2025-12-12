"""
Module phân tích Disk chuyên sâu
Phát hiện file ẩn, suspicious files, disk usage, ransomware indicators
"""

import subprocess
import os
import hashlib
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from pathlib import Path
import json


class DiskAnalyzer:
    def __init__(self, sysinternals_path: str = "./SysinternalsSuite"):
        """
        Khởi tạo Disk Analyzer

        Args:
            sysinternals_path: Đường dẫn đến Sysinternals Suite
        """
        self.sysinternals_path = Path(sysinternals_path)

        # Ransomware file extensions
        self.ransomware_extensions = [
            ".locked", ".encrypted", ".crypto", ".crypt",
            ".locky", ".zepto", ".cerber", ".vvv",
            ".xyz", ".zzz", ".aaa", ".abc",
            ".encrypted", ".enc", ".crypted",
            ".wannacry", ".wcry", ".wncry",
            ".exx", ".ezz", ".ecc", ".dharma",
            ".wallet", ".onion", ".r5a", ".KRAB",
            ".hydracrypt", ".nuclear", ".cerber3"
        ]

        # Suspicious file names
        self.suspicious_filenames = [
            "how to decrypt", "decrypt", "readme",
            "recover", "restore", "instruction",
            "_how_recover", "_how_to_decrypt",
            "!!", "read me", "read_me",
            "your files", "recover_instructions"
        ]

        # Suspicious file locations
        self.suspicious_locations = [
            "\\AppData\\Local\\Temp\\",
            "\\Users\\Public\\",
            "\\ProgramData\\",
            "\\Windows\\Temp\\",
            "$Recycle.Bin"
        ]

    def analyze_disk_usage(self, path: str = "C:\\") -> Dict:
        """
        Phân tích disk usage sử dụng Du

        Args:
            path: Đường dẫn cần phân tích

        Returns:
            Dictionary chứa disk usage info
        """
        du_path = self.sysinternals_path / "du64.exe"

        result = {
            "tool": "du",
            "path": path,
            "timestamp": datetime.now().isoformat(),
            "directories": [],
            "large_directories": []
        }

        if not du_path.exists():
            result["error"] = "du64.exe not found"
            return result

        try:
            cmd = [str(du_path), "-accepteula", "-l", "1", "-v", path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')

                for line in lines:
                    if path in line and "Files:" in line:
                        # Parse: Size, Files, Directories, Path
                        parts = line.split()
                        if len(parts) >= 4:
                            dir_info = {
                                "path": ' '.join(parts[3:]),
                                "size": parts[0],
                                "files": parts[1]
                            }

                            result["directories"].append(dir_info)

                            # Check for abnormally large directories
                            try:
                                size_bytes = int(parts[0].replace(',', ''))
                                if size_bytes > 1_000_000_000:  # > 1GB
                                    result["large_directories"].append({
                                        **dir_info,
                                        "size_bytes": size_bytes,
                                        "note": "Unusually large directory"
                                    })
                            except:
                                pass

                result["raw_output"] = proc.stdout

        except Exception as e:
            result["error"] = str(e)

        return result

    def find_alternate_data_streams(self, path: str) -> Dict:
        """
        Tìm Alternate Data Streams sử dụng Streams

        Args:
            path: Đường dẫn cần quét

        Returns:
            Dictionary chứa ADS findings
        """
        streams_path = self.sysinternals_path / "streams64.exe"

        result = {
            "tool": "streams",
            "path": path,
            "timestamp": datetime.now().isoformat(),
            "streams": [],
            "suspicious_streams": []
        }

        if not streams_path.exists():
            result["error"] = "streams64.exe not found"
            return result

        try:
            cmd = [str(streams_path), "-accepteula", "-s", path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')

                for line in lines:
                    if ':' in line and not line.startswith('Streams'):
                        parts = line.split(':')
                        if len(parts) >= 3:
                            file_path = parts[0].strip()
                            stream_name = parts[1].strip()
                            size = parts[2].strip() if len(parts) > 2 else ""

                            stream_info = {
                                "file": file_path,
                                "stream": stream_name,
                                "size": size
                            }

                            result["streams"].append(stream_info)

                            # Zone.Identifier is normal, others may be suspicious
                            if stream_name != "Zone.Identifier":
                                result["suspicious_streams"].append({
                                    **stream_info,
                                    "severity": "high",
                                    "note": "Non-standard ADS - may contain hidden data/malware"
                                })

                result["raw_output"] = proc.stdout

        except Exception as e:
            result["error"] = str(e)

        return result

    def scan_for_ransomware_indicators(self, paths: List[str] = None) -> Dict:
        """
        Quét tìm dấu hiệu ransomware

        Args:
            paths: Danh sách đường dẫn cần quét

        Returns:
            Dictionary chứa ransomware indicators
        """
        if not paths:
            paths = [
                os.path.expanduser("~\\Desktop"),
                os.path.expanduser("~\\Documents"),
                os.path.expanduser("~\\Downloads"),
                "C:\\Users\\Public"
            ]

        result = {
            "tool": "ransomware_scan",
            "timestamp": datetime.now().isoformat(),
            "scanned_paths": paths,
            "ransomware_indicators": [],
            "suspicious_files": [],
            "ransom_notes": []
        }

        for base_path in paths:
            if not os.path.exists(base_path):
                continue

            print(f"  Scanning {base_path}...")

            try:
                # Walk directory tree
                for root, dirs, files in os.walk(base_path):
                    # Limit depth to avoid too long scan
                    depth = root[len(base_path):].count(os.sep)
                    if depth > 3:
                        continue

                    for filename in files:
                        file_path = os.path.join(root, filename)
                        file_lower = filename.lower()

                        # Check for ransomware extensions
                        for ext in self.ransomware_extensions:
                            if file_lower.endswith(ext):
                                result["ransomware_indicators"].append({
                                    "path": file_path,
                                    "type": "encrypted_file",
                                    "extension": ext,
                                    "severity": "critical",
                                    "note": f"File with ransomware extension {ext}"
                                })
                                break

                        # Check for ransom notes
                        for note_pattern in self.suspicious_filenames:
                            if note_pattern in file_lower:
                                # Read first few lines if text file
                                try:
                                    if file_lower.endswith(('.txt', '.html', '.htm')):
                                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                                            content = f.read(500)  # First 500 chars

                                        # Check for ransom keywords
                                        ransom_keywords = [
                                            "bitcoin", "decrypt", "ransom", "payment",
                                            "crypto", "wallet", "tor", ".onion"
                                        ]

                                        if any(kw in content.lower() for kw in ransom_keywords):
                                            result["ransom_notes"].append({
                                                "path": file_path,
                                                "type": "ransom_note",
                                                "severity": "critical",
                                                "content_preview": content[:200]
                                            })
                                except:
                                    pass

            except PermissionError:
                continue
            except Exception as e:
                result.setdefault("errors", []).append(f"Error scanning {base_path}: {str(e)}")

        # Assess overall risk
        if result["ransomware_indicators"] or result["ransom_notes"]:
            result["risk_level"] = "CRITICAL"
            result["warning"] = "POSSIBLE RANSOMWARE INFECTION DETECTED!"
        else:
            result["risk_level"] = "LOW"

        return result

    def find_recently_modified_files(self, path: str, hours: int = 24) -> Dict:
        """
        Tìm files được modified gần đây

        Args:
            path: Đường dẫn cần quét
            hours: Số giờ gần đây

        Returns:
            Dictionary chứa recently modified files
        """
        result = {
            "tool": "recent_files",
            "path": path,
            "hours": hours,
            "timestamp": datetime.now().isoformat(),
            "recent_files": [],
            "mass_modification": False
        }

        threshold = datetime.now() - timedelta(hours=hours)

        try:
            file_count = 0
            for root, dirs, files in os.walk(path):
                depth = root[len(path):].count(os.sep)
                if depth > 2:  # Limit depth
                    continue

                for filename in files:
                    try:
                        file_path = os.path.join(root, filename)
                        mtime = datetime.fromtimestamp(os.path.getmtime(file_path))

                        if mtime > threshold:
                            file_count += 1
                            if len(result["recent_files"]) < 100:  # Limit results
                                result["recent_files"].append({
                                    "path": file_path,
                                    "modified": mtime.isoformat(),
                                    "size": os.path.getsize(file_path)
                                })

                    except:
                        continue

            result["total_recent_files"] = file_count

            # Check for mass modification (ransomware indicator)
            if file_count > 100:
                result["mass_modification"] = True
                result["warning"] = f"{file_count} files modified in last {hours} hours - possible ransomware!"
                result["severity"] = "critical"

        except Exception as e:
            result["error"] = str(e)

        return result

    def check_suspicious_file_locations(self) -> Dict:
        """
        Kiểm tra các vị trí file đáng ngờ

        Returns:
            Dictionary chứa suspicious files
        """
        result = {
            "tool": "suspicious_locations",
            "timestamp": datetime.now().isoformat(),
            "suspicious_files": []
        }

        # Expand suspicious locations
        locations_to_check = []
        for loc in self.suspicious_locations:
            if "%USERPROFILE%" in loc:
                loc = loc.replace("%USERPROFILE%", os.path.expanduser("~"))
            elif "%TEMP%" in loc:
                loc = loc.replace("%TEMP%", os.environ.get("TEMP", ""))

            # Expand wildcards
            if "\\" in loc:
                locations_to_check.append(loc)

        for location in locations_to_check:
            try:
                # Get parent directory
                parent = os.path.dirname(location) if os.path.isfile(location) else location

                if not os.path.exists(parent):
                    continue

                # List executable files
                for item in os.listdir(parent):
                    item_path = os.path.join(parent, item)

                    if os.path.isfile(item_path):
                        # Check for executables
                        if item.lower().endswith(('.exe', '.dll', '.sys', '.bat', '.ps1', '.vbs')):
                            result["suspicious_files"].append({
                                "path": item_path,
                                "location": location,
                                "type": os.path.splitext(item)[1],
                                "size": os.path.getsize(item_path),
                                "reason": f"Executable in suspicious location: {location}"
                            })

            except PermissionError:
                continue
            except Exception as e:
                result.setdefault("errors", []).append(f"Error: {str(e)}")

        return result

    def analyze_file_signatures(self, file_path: str) -> Dict:
        """
        Phân tích file signature (magic bytes)

        Args:
            file_path: Đường dẫn file

        Returns:
            Dictionary chứa file signature info
        """
        result = {
            "tool": "file_signature",
            "path": file_path,
            "timestamp": datetime.now().isoformat(),
            "signature": None,
            "mismatch": False
        }

        # Common file signatures
        signatures = {
            b'MZ': 'PE Executable',
            b'PK': 'ZIP/JAR/APK',
            b'\x89PNG': 'PNG Image',
            b'GIF8': 'GIF Image',
            b'\xFF\xD8\xFF': 'JPEG Image',
            b'%PDF': 'PDF Document',
            b'{\rtf': 'RTF Document',
        }

        try:
            with open(file_path, 'rb') as f:
                header = f.read(10)

                # Check signature
                for sig, file_type in signatures.items():
                    if header.startswith(sig):
                        result["signature"] = file_type
                        break

                # Check for extension mismatch
                ext = os.path.splitext(file_path)[1].lower()
                if result["signature"]:
                    # PE executable disguised as image/document
                    if result["signature"] == "PE Executable" and ext in ['.jpg', '.png', '.pdf', '.doc']:
                        result["mismatch"] = True
                        result["warning"] = f"File signature ({result['signature']}) doesn't match extension ({ext})"
                        result["severity"] = "high"

                # Calculate hash
                f.seek(0)
                file_hash = hashlib.md5()
                while chunk := f.read(8192):
                    file_hash.update(chunk)

                result["md5"] = file_hash.hexdigest()

        except Exception as e:
            result["error"] = str(e)

        return result

    def full_disk_scan(self, paths: List[str] = None) -> Dict:
        """
        Quét toàn diện disk

        Args:
            paths: Danh sách đường dẫn cần quét

        Returns:
            Dictionary chứa tất cả kết quả
        """
        print("\n[Disk Analyzer] Bắt đầu quét disk toàn diện...")

        if not paths:
            paths = [os.path.expanduser("~")]

        results = {
            "timestamp": datetime.now().isoformat(),
            "scans": {}
        }

        # 1. Disk usage
        print("[1/6] Phân tích disk usage...")
        results["scans"]["disk_usage"] = self.analyze_disk_usage(paths[0] if paths else "C:\\")

        # 2. Alternate Data Streams
        print("[2/6] Tìm Alternate Data Streams...")
        results["scans"]["streams"] = self.find_alternate_data_streams(paths[0] if paths else os.path.expanduser("~"))

        # 3. Ransomware indicators
        print("[3/6] Quét ransomware indicators...")
        results["scans"]["ransomware"] = self.scan_for_ransomware_indicators(paths)

        # 4. Recently modified files
        print("[4/6] Tìm files modified gần đây...")
        results["scans"]["recent_files"] = self.find_recently_modified_files(
            paths[0] if paths else os.path.expanduser("~\\Documents"),
            hours=24
        )

        # 5. Suspicious locations
        print("[5/6] Kiểm tra suspicious file locations...")
        results["scans"]["suspicious_locations"] = self.check_suspicious_file_locations()

        # 6. Critical assessment
        print("[6/6] Đánh giá tổng thể...")
        critical_indicators = []

        if results["scans"]["ransomware"].get("risk_level") == "CRITICAL":
            critical_indicators.append("Ransomware indicators detected")

        if results["scans"]["recent_files"].get("mass_modification"):
            critical_indicators.append("Mass file modification detected")

        if len(results["scans"]["streams"].get("suspicious_streams", [])) > 10:
            critical_indicators.append("Multiple suspicious ADS found")

        results["critical_indicators"] = critical_indicators
        results["overall_risk"] = "CRITICAL" if critical_indicators else "LOW"

        print("[Disk Analyzer] Hoàn thành quét disk!")

        return results


if __name__ == "__main__":
    # Test
    analyzer = DiskAnalyzer()

    print("=== DISK ANALYZER TEST ===")
    results = analyzer.full_disk_scan()

    print("\n=== SUMMARY ===")
    print(f"ADS found: {len(results['scans']['streams'].get('streams', []))}")
    print(f"Suspicious ADS: {len(results['scans']['streams'].get('suspicious_streams', []))}")
    print(f"Ransomware risk: {results['scans']['ransomware'].get('risk_level', 'UNKNOWN')}")
    print(f"Recent files: {results['scans']['recent_files'].get('total_recent_files', 0)}")
    print(f"Suspicious files: {len(results['scans']['suspicious_locations'].get('suspicious_files', []))}")
    print(f"\nOVERALL RISK: {results['overall_risk']}")
