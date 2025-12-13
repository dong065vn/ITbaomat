"""
Registry Analyzer - Detect persistence mechanisms, registry hijacking
"""

import winreg
import subprocess
from typing import Dict, List, Optional
from .base import BaseAnalyzer, SuspiciousPatterns


class RegistryAnalyzer(BaseAnalyzer):
    """Registry security analyzer"""
    
    ANALYZER_NAME = "registry"
    ANALYZER_DESCRIPTION = "Registry persistence and hijacking analyzer"
    
    # Persistence registry keys
    PERSISTENCE_KEYS = {
        "Run": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "RunOnce": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "RunServices": r"Software\Microsoft\Windows\CurrentVersion\RunServices",
        "Policies_Run": r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "Winlogon": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "AppInit_DLLs": r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        "IFEO": r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "Services": r"SYSTEM\CurrentControlSet\Services",
    }
    
    def full_scan(self, **kwargs) -> Dict:
        """Run full registry scan / Quét Registry đầy đủ"""
        self.logger.info("Đang bắt đầu quét Registry đầy đủ...")
        
        self._results = {
            "timestamp": self._create_result("full_scan")["timestamp"],
            "scans": {}
        }
        
        self._log_progress(1, 5, "Đang quét khóa persistence...")
        self._results["scans"]["persistence"] = self._scan_persistence_keys()
        
        self._log_progress(2, 5, "Đang quét khóa dịch vụ...")
        self._results["scans"]["services"] = self._scan_services()
        
        self._log_progress(3, 5, "Đang kiểm tra IFEO hijacking...")
        self._results["scans"]["ifeo"] = self._scan_ifeo()
        
        self._log_progress(4, 5, "Đang kiểm tra AppInit_DLLs...")
        self._results["scans"]["appinit"] = self._scan_appinit_dlls()
        
        self._log_progress(5, 5, "Đang quét Browser Helper Objects...")
        self._results["scans"]["bho"] = self._scan_bho()
        
        self.logger.info("Quét Registry hoàn tất")
        return self._results
    
    def quick_scan(self, **kwargs) -> Dict:
        """Run quick registry scan / Quét Registry nhanh"""
        self.logger.info("Đang bắt đầu quét Registry nhanh...")
        
        self._results = {
            "timestamp": self._create_result("quick_scan")["timestamp"],
            "scans": {}
        }
        
        self._results["scans"]["persistence"] = self._scan_persistence_keys()
        self._results["scans"]["ifeo"] = self._scan_ifeo()
        
        return self._results
    
    def _scan_persistence_keys(self) -> Dict:
        """Scan registry persistence keys"""
        result = self._create_result("persistence")
        
        for key_name, key_path in self.PERSISTENCE_KEYS.items():
            if key_name in ["Services", "IFEO"]:  # Handled separately
                continue
            
            self.logger.debug(f"Checking {key_name}...")
            
            for root_key, root_name in [
                (winreg.HKEY_CURRENT_USER, "HKCU"),
                (winreg.HKEY_LOCAL_MACHINE, "HKLM")
            ]:
                try:
                    key = winreg.OpenKey(root_key, key_path, 0, winreg.KEY_READ)
                    
                    i = 0
                    while True:
                        try:
                            name, data, vtype = winreg.EnumValue(key, i)
                            
                            entry = {
                                "key": f"{root_name}\\{key_path}",
                                "name": name,
                                "data": str(data),
                                "type": vtype,
                                "category": key_name
                            }
                            
                            is_suspicious = self._is_suspicious_entry(entry)
                            self._add_finding(result, entry, is_suspicious)
                            
                            i += 1
                        except OSError:
                            break
                    
                    winreg.CloseKey(key)
                    
                except FileNotFoundError:
                    pass
                except PermissionError:
                    result["errors"].append(f"Permission denied: {root_name}\\{key_path}")
                except Exception as e:
                    result["errors"].append(f"Error: {root_name}\\{key_path}: {e}")
        
        return result
    
    def _scan_services(self) -> Dict:
        """Scan service registry keys"""
        result = self._create_result("services")
        
        services_path = r"SYSTEM\CurrentControlSet\Services"
        
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, services_path, 0, winreg.KEY_READ)
            
            i = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(key, i)
                    
                    try:
                        service_key = winreg.OpenKey(key, subkey_name, 0, winreg.KEY_READ)
                        
                        service = {
                            "name": subkey_name,
                            "key": f"HKLM\\{services_path}\\{subkey_name}"
                        }
                        
                        # Get service values
                        for value_name in ["ImagePath", "DisplayName", "Start"]:
                            try:
                                value, _ = winreg.QueryValueEx(service_key, value_name)
                                service[value_name.lower()] = value
                            except FileNotFoundError:
                                pass
                        
                        winreg.CloseKey(service_key)
                        
                        if "imagepath" in service:
                            is_suspicious = self._is_suspicious_service(service)
                            self._add_finding(result, service, is_suspicious)
                            
                    except PermissionError:
                        pass
                    
                    i += 1
                except OSError:
                    break
            
            winreg.CloseKey(key)
            
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_ifeo(self) -> Dict:
        """Scan Image File Execution Options (IFEO) for hijacking"""
        result = self._create_result("ifeo")
        
        ifeo_path = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        
        for root_key, root_name in [
            (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
            (winreg.HKEY_CURRENT_USER, "HKCU")
        ]:
            try:
                key = winreg.OpenKey(root_key, ifeo_path, 0, winreg.KEY_READ)
                
                i = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        
                        try:
                            ifeo_key = winreg.OpenKey(key, subkey_name, 0, winreg.KEY_READ)
                            debugger, _ = winreg.QueryValueEx(ifeo_key, "Debugger")
                            
                            entry = {
                                "key": f"{root_name}\\{ifeo_path}\\{subkey_name}",
                                "target": subkey_name,
                                "debugger": debugger,
                                "severity": "critical"
                            }
                            
                            # IFEO with Debugger is almost always suspicious
                            self._add_finding(result, entry, is_suspicious=True)
                            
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
                result["errors"].append(str(e))
        
        return result
    
    def _scan_appinit_dlls(self) -> Dict:
        """Scan AppInit_DLLs - DLLs loaded into every process"""
        result = self._create_result("appinit_dlls")
        result["enabled"] = False
        result["dlls"] = []
        
        appinit_path = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"
        
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, appinit_path, 0, winreg.KEY_READ)
            
            try:
                appinit_dlls, _ = winreg.QueryValueEx(key, "AppInit_DLLs")
                if appinit_dlls:
                    result["dlls"] = appinit_dlls.split()
                    
                    try:
                        load_appinit, _ = winreg.QueryValueEx(key, "LoadAppInit_DLLs")
                        result["enabled"] = (load_appinit == 1)
                    except FileNotFoundError:
                        pass
                    
                    if result["enabled"] and result["dlls"]:
                        self._add_finding(result, {
                            "type": "appinit_enabled",
                            "dlls": result["dlls"],
                            "severity": "critical",
                            "message": "AppInit_DLLs enabled - high risk!"
                        }, is_suspicious=True)
                        
            except FileNotFoundError:
                pass
            
            winreg.CloseKey(key)
            
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_bho(self) -> Dict:
        """Scan Browser Helper Objects"""
        result = self._create_result("bho")
        
        bho_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
        
        for root_key, root_name in [
            (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
            (winreg.HKEY_CURRENT_USER, "HKCU")
        ]:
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
                        
                        # Try to get DLL path from CLSID
                        try:
                            clsid_key = winreg.OpenKey(
                                winreg.HKEY_CLASSES_ROOT,
                                f"CLSID\\{clsid}\\InprocServer32",
                                0, winreg.KEY_READ
                            )
                            dll_path, _ = winreg.QueryValueEx(clsid_key, "")
                            bho["dll_path"] = dll_path
                            winreg.CloseKey(clsid_key)
                        except Exception:
                            pass
                        
                        is_suspicious = False
                        if "dll_path" in bho:
                            is_suspicious = SuspiciousPatterns.is_suspicious_path(bho["dll_path"])
                        
                        self._add_finding(result, bho, is_suspicious)
                        
                        i += 1
                    except OSError:
                        break
                
                winreg.CloseKey(key)
                
            except FileNotFoundError:
                pass
            except Exception as e:
                result["errors"].append(str(e))
        
        return result
    
    def _is_suspicious_entry(self, entry: Dict) -> bool:
        """Check if registry entry is suspicious"""
        data = entry.get("data", "").lower()
        
        # Check for suspicious paths
        if SuspiciousPatterns.is_suspicious_path(data):
            return True
        
        # Check for script execution
        script_indicators = [
            "powershell", "cmd", "wscript", "cscript",
            ".vbs", ".js", ".hta", ".bat", ".ps1"
        ]
        if any(ind in data for ind in script_indicators):
            return True
        
        return False
    
    def _is_suspicious_service(self, service: Dict) -> bool:
        """Check if service is suspicious"""
        image_path = service.get("imagepath", "").lower()
        start_type = service.get("start", 999)
        
        # Check path
        if SuspiciousPatterns.is_suspicious_path(image_path):
            return True
        
        # Auto-start from suspicious location
        if start_type == 2:  # AUTO_START
            suspicious_locs = ["temp", "appdata", "users\\public"]
            if any(loc in image_path for loc in suspicious_locs):
                return True
        
        return False
