"""
Module phân tích Registry chuyên sâu
Phát hiện persistence mechanisms, registry hijacking, malware keys
"""

import subprocess
import winreg
import json
from typing import Dict, List, Optional, Tuple
from datetime import datetime
from pathlib import Path


class RegistryAnalyzer:
    def __init__(self, sysinternals_path: str = "./SysinternalsSuite"):
        """
        Khởi tạo Registry Analyzer

        Args:
            sysinternals_path: Đường dẫn đến Sysinternals Suite
        """
        self.sysinternals_path = Path(sysinternals_path)

        # Các registry keys quan trọng cho persistence
        self.persistence_keys = {
            "Run": r"Software\Microsoft\Windows\CurrentVersion\Run",
            "RunOnce": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "RunServices": r"Software\Microsoft\Windows\CurrentVersion\RunServices",
            "RunServicesOnce": r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
            "Policies_Explorer_Run": r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            "Winlogon": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "Userinit": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
            "Shell": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
            "AppInit_DLLs": r"Software\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs",
            "BootExecute": r"SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute",
            "Image_File_Execution": r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            "Services": r"SYSTEM\CurrentControlSet\Services",
            "Scheduled_Tasks": r"Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks",
        }

        # Suspicious registry values
        self.suspicious_patterns = [
            "temp", "tmp", "appdata\\local\\temp",
            "users\\public", "programdata",
            "download", "downloads",
            "powershell", "cmd", "wscript", "cscript",
            "rundll32", "regsvr32", "mshta",
            ".vbs", ".js", ".hta", ".bat", ".ps1"
        ]

    def scan_persistence_keys(self) -> Dict:
        """
        Quét các registry keys dùng cho persistence

        Returns:
            Dictionary chứa persistence entries
        """
        result = {
            "tool": "registry_persistence",
            "timestamp": datetime.now().isoformat(),
            "entries": [],
            "suspicious_entries": []
        }

        for key_name, key_path in self.persistence_keys.items():
            print(f"  Checking {key_name}...")

            # Try both HKCU and HKLM
            for root_key, root_name in [(winreg.HKEY_CURRENT_USER, "HKCU"),
                                         (winreg.HKEY_LOCAL_MACHINE, "HKLM")]:
                try:
                    key = winreg.OpenKey(root_key, key_path, 0, winreg.KEY_READ)

                    i = 0
                    while True:
                        try:
                            value_name, value_data, value_type = winreg.EnumValue(key, i)

                            entry = {
                                "key": f"{root_name}\\{key_path}",
                                "name": value_name,
                                "data": str(value_data),
                                "type": value_type,
                                "category": key_name
                            }

                            result["entries"].append(entry)

                            # Check if suspicious
                            if self._is_suspicious_registry_entry(entry):
                                result["suspicious_entries"].append({
                                    **entry,
                                    "reasons": self._get_registry_suspicion_reasons(entry)
                                })

                            i += 1
                        except OSError:
                            break

                    winreg.CloseKey(key)

                except FileNotFoundError:
                    # Key doesn't exist, skip
                    pass
                except PermissionError:
                    result.setdefault("errors", []).append(
                        f"Permission denied: {root_name}\\{key_path}"
                    )
                except Exception as e:
                    result.setdefault("errors", []).append(
                        f"Error reading {root_name}\\{key_path}: {str(e)}"
                    )

        return result

    def scan_service_keys(self) -> Dict:
        """
        Quét registry keys của services

        Returns:
            Dictionary chứa service entries
        """
        result = {
            "tool": "registry_services",
            "timestamp": datetime.now().isoformat(),
            "services": [],
            "suspicious_services": []
        }

        services_path = r"SYSTEM\CurrentControlSet\Services"

        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, services_path, 0, winreg.KEY_READ)

            i = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(key, i)

                    # Open service subkey
                    try:
                        service_key = winreg.OpenKey(key, subkey_name, 0, winreg.KEY_READ)

                        service_info = {
                            "name": subkey_name,
                            "key": f"HKLM\\{services_path}\\{subkey_name}"
                        }

                        # Get service values
                        try:
                            image_path, _ = winreg.QueryValueEx(service_key, "ImagePath")
                            service_info["image_path"] = image_path
                        except:
                            pass

                        try:
                            display_name, _ = winreg.QueryValueEx(service_key, "DisplayName")
                            service_info["display_name"] = display_name
                        except:
                            pass

                        try:
                            start, _ = winreg.QueryValueEx(service_key, "Start")
                            service_info["start_type"] = start
                        except:
                            pass

                        winreg.CloseKey(service_key)

                        if "image_path" in service_info:
                            result["services"].append(service_info)

                            # Check if suspicious
                            if self._is_suspicious_service(service_info):
                                result["suspicious_services"].append({
                                    **service_info,
                                    "reason": self._get_service_suspicion_reason(service_info)
                                })

                    except PermissionError:
                        pass

                    i += 1
                except OSError:
                    break

            winreg.CloseKey(key)

        except Exception as e:
            result["error"] = str(e)

        return result

    def check_image_file_execution_options(self) -> Dict:
        """
        Kiểm tra Image File Execution Options (IFEO) - often used for debugging or hijacking

        Returns:
            Dictionary chứa IFEO entries
        """
        result = {
            "tool": "ifeo_check",
            "timestamp": datetime.now().isoformat(),
            "entries": [],
            "suspicious_entries": []
        }

        ifeo_path = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"

        for root_key, root_name in [(winreg.HKEY_LOCAL_MACHINE, "HKLM"),
                                     (winreg.HKEY_CURRENT_USER, "HKCU")]:
            try:
                key = winreg.OpenKey(root_key, ifeo_path, 0, winreg.KEY_READ)

                i = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, i)

                        # Check if has Debugger value
                        try:
                            ifeo_key = winreg.OpenKey(key, subkey_name, 0, winreg.KEY_READ)
                            debugger, _ = winreg.QueryValueEx(ifeo_key, "Debugger")

                            entry = {
                                "key": f"{root_name}\\{ifeo_path}\\{subkey_name}",
                                "target": subkey_name,
                                "debugger": debugger
                            }

                            result["entries"].append(entry)

                            # IFEO entries are often suspicious (except for legitimate debugging)
                            result["suspicious_entries"].append({
                                **entry,
                                "reason": "IFEO Debugger set - may hijack process execution"
                            })

                            winreg.CloseKey(ifeo_key)
                        except FileNotFoundError:
                            pass

                        i += 1
                    except OSError:
                        break

                winreg.CloseKey(key)

            except FileNotFoundError:
                pass
            except Exception as e:
                result.setdefault("errors", []).append(f"Error: {str(e)}")

        return result

    def check_appinit_dlls(self) -> Dict:
        """
        Kiểm tra AppInit_DLLs - DLLs loaded into every process

        Returns:
            Dictionary chứa AppInit_DLLs
        """
        result = {
            "tool": "appinit_dlls",
            "timestamp": datetime.now().isoformat(),
            "dlls": [],
            "enabled": False,
            "severity": "critical" if False else "info"
        }

        appinit_path = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"

        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, appinit_path, 0, winreg.KEY_READ)

            try:
                appinit_dlls, _ = winreg.QueryValueEx(key, "AppInit_DLLs")
                if appinit_dlls:
                    result["dlls"] = appinit_dlls.split()

                    # Check if enabled
                    try:
                        load_appinit, _ = winreg.QueryValueEx(key, "LoadAppInit_DLLs")
                        result["enabled"] = (load_appinit == 1)

                        if result["enabled"] and result["dlls"]:
                            result["severity"] = "critical"
                            result["warning"] = "AppInit_DLLs are ENABLED and configured - high risk!"
                    except:
                        pass

            except FileNotFoundError:
                pass

            winreg.CloseKey(key)

        except Exception as e:
            result["error"] = str(e)

        return result

    def scan_browser_helper_objects(self) -> Dict:
        """
        Quét Browser Helper Objects (BHOs) - often used by adware/malware

        Returns:
            Dictionary chứa BHOs
        """
        result = {
            "tool": "bho_scan",
            "timestamp": datetime.now().isoformat(),
            "bhos": [],
            "suspicious_bhos": []
        }

        bho_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"

        for root_key, root_name in [(winreg.HKEY_LOCAL_MACHINE, "HKLM"),
                                     (winreg.HKEY_CURRENT_USER, "HKCU")]:
            try:
                key = winreg.OpenKey(root_key, bho_path, 0, winreg.KEY_READ)

                i = 0
                while True:
                    try:
                        clsid = winreg.EnumKey(key, i)

                        bho = {
                            "key": f"{root_name}\\{bho_path}",
                            "clsid": clsid
                        }

                        # Try to get BHO details from CLSID
                        try:
                            clsid_key = winreg.OpenKey(winreg.HKEY_CLASSES_ROOT,
                                                       f"CLSID\\{clsid}\\InprocServer32",
                                                       0, winreg.KEY_READ)
                            dll_path, _ = winreg.QueryValueEx(clsid_key, "")
                            bho["dll_path"] = dll_path
                            winreg.CloseKey(clsid_key)
                        except:
                            pass

                        result["bhos"].append(bho)

                        # BHOs are often suspicious if unknown
                        # Would need to check against known good BHOs
                        # For now, mark all as potentially suspicious
                        if "dll_path" in bho:
                            dll_lower = bho["dll_path"].lower()
                            if any(pattern in dll_lower for pattern in self.suspicious_patterns):
                                result["suspicious_bhos"].append({
                                    **bho,
                                    "reason": "BHO DLL in suspicious location"
                                })

                        i += 1
                    except OSError:
                        break

                winreg.CloseKey(key)

            except FileNotFoundError:
                pass
            except Exception as e:
                result.setdefault("errors", []).append(f"Error: {str(e)}")

        return result

    def check_registry_permissions(self, key_path: str) -> Dict:
        """
        Kiểm tra quyền của registry key (sử dụng accesschk)

        Args:
            key_path: Registry key path

        Returns:
            Dictionary chứa permission info
        """
        accesschk_path = self.sysinternals_path / "accesschk64.exe"

        result = {
            "tool": "accesschk",
            "key": key_path,
            "timestamp": datetime.now().isoformat(),
            "permissions": [],
            "weak_permissions": False
        }

        if not accesschk_path.exists():
            result["error"] = "accesschk64.exe not found"
            return result

        try:
            cmd = [str(accesschk_path), "-accepteula", "-k", key_path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if proc.returncode == 0:
                result["raw_output"] = proc.stdout

                # Parse output for permissions
                if "Everyone" in proc.stdout or "Users" in proc.stdout:
                    if "KEY_ALL_ACCESS" in proc.stdout or "KEY_WRITE" in proc.stdout:
                        result["weak_permissions"] = True
                        result["warning"] = "Weak permissions detected - Everyone or Users have write access"

        except Exception as e:
            result["error"] = str(e)

        return result

    def _is_suspicious_registry_entry(self, entry: Dict) -> bool:
        """Kiểm tra registry entry có đáng ngờ không"""
        data = entry.get("data", "").lower()

        # Check for suspicious patterns
        for pattern in self.suspicious_patterns:
            if pattern in data:
                return True

        # Check if value is empty or suspicious
        if not data or data == "":
            return False

        return False

    def _get_registry_suspicion_reasons(self, entry: Dict) -> List[str]:
        """Lấy lý do registry entry đáng ngờ"""
        reasons = []
        data = entry.get("data", "").lower()

        if "temp" in data or "tmp" in data:
            reasons.append("Executable in temp directory")

        if "powershell" in data or "cmd" in data:
            reasons.append("Uses command shell")

        if any(ext in data for ext in [".vbs", ".js", ".hta", ".bat", ".ps1"]):
            reasons.append("Script file type")

        if "appdata\\local\\temp" in data:
            reasons.append("User temp directory")

        if "users\\public" in data or "programdata" in data:
            reasons.append("Commonly used by malware")

        return reasons

    def _is_suspicious_service(self, service: Dict) -> bool:
        """Kiểm tra service có đáng ngờ không"""
        image_path = service.get("image_path", "").lower()

        # Check path
        for pattern in self.suspicious_patterns:
            if pattern in image_path:
                return True

        # Check if auto-start
        start_type = service.get("start_type", 999)
        if start_type == 2:  # AUTO_START
            # Auto-start from suspicious location
            if any(pattern in image_path for pattern in ["temp", "appdata", "users\\public"]):
                return True

        return False

    def _get_service_suspicion_reason(self, service: Dict) -> str:
        """Lấy lý do service đáng ngờ"""
        image_path = service.get("image_path", "").lower()

        if "temp" in image_path:
            return "Service executable in temp directory"

        if "users\\public" in image_path:
            return "Service in Public user directory"

        if "appdata" in image_path:
            return "Service in AppData directory"

        return "Suspicious service configuration"

    def full_registry_scan(self) -> Dict:
        """
        Quét toàn diện registry

        Returns:
            Dictionary chứa tất cả kết quả
        """
        print("\n[Registry Analyzer] Bắt đầu quét registry toàn diện...")

        results = {
            "timestamp": datetime.now().isoformat(),
            "scans": {}
        }

        # 1. Persistence keys
        print("[1/6] Quét persistence keys...")
        results["scans"]["persistence"] = self.scan_persistence_keys()

        # 2. Services
        print("[2/6] Quét service keys...")
        results["scans"]["services"] = self.scan_service_keys()

        # 3. IFEO
        print("[3/6] Kiểm tra Image File Execution Options...")
        results["scans"]["ifeo"] = self.check_image_file_execution_options()

        # 4. AppInit DLLs
        print("[4/6] Kiểm tra AppInit_DLLs...")
        results["scans"]["appinit"] = self.check_appinit_dlls()

        # 5. BHOs
        print("[5/6] Quét Browser Helper Objects...")
        results["scans"]["bho"] = self.scan_browser_helper_objects()

        # 6. Permissions check (for critical keys)
        print("[6/6] Kiểm tra permissions...")
        critical_keys = [
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\SYSTEM\CurrentControlSet\Services"
        ]

        permissions_results = []
        for key in critical_keys:
            perm_result = self.check_registry_permissions(key)
            if not perm_result.get("error"):
                permissions_results.append(perm_result)

        results["scans"]["permissions"] = permissions_results

        print("[Registry Analyzer] Hoàn thành quét registry!")

        return results


if __name__ == "__main__":
    # Test
    analyzer = RegistryAnalyzer()

    print("=== REGISTRY ANALYZER TEST ===")
    results = analyzer.full_registry_scan()

    print("\n=== SUMMARY ===")
    print(f"Persistence entries: {len(results['scans']['persistence'].get('entries', []))}")
    print(f"Suspicious persistence: {len(results['scans']['persistence'].get('suspicious_entries', []))}")
    print(f"Services: {len(results['scans']['services'].get('services', []))}")
    print(f"Suspicious services: {len(results['scans']['services'].get('suspicious_services', []))}")
    print(f"IFEO entries: {len(results['scans']['ifeo'].get('entries', []))}")
    print(f"BHOs: {len(results['scans']['bho'].get('bhos', []))}")
    print(f"AppInit DLLs enabled: {results['scans']['appinit'].get('enabled', False)}")
