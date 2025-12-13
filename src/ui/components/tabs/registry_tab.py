"""Registry Tab - Tab Registry"""
from .base_tab import BaseTab
from ....utils.lang import RESULTS


class RegistryTab(BaseTab):
    TAB_NAME = "Registry"
    TAB_ICON = "📝"
    
    def update_results(self, results: dict):
        """Update with registry scan results / Cập nhật kết quả quét Registry"""
        self.clear()
        
        registry = results.get("module_results", {}).get("registry", {})
        scans = registry.get("scans", {})
        
        # Persistence
        pers = scans.get("persistence", {})
        self.append(RESULTS["persistence_keys"] + "\n")
        self.append(RESULTS["total_entries"].format(count=len(pers.get('findings', []))) + "\n")
        self.append(RESULTS["suspicious_count"].format(count=len(pers.get('suspicious', []))) + "\n\n")
        
        if pers.get("suspicious"):
            self.append(RESULTS["suspicious_persistence"] + "\n")
            for e in pers.get("suspicious", []):
                self.append(f"  [{e.get('category')}] {e.get('name')}\n")
                self.append(f"    Đường dẫn: {e.get('data')[:80]}...\n")
            self.append("\n")
        
        # IFEO
        ifeo = scans.get("ifeo", {})
        self.append(RESULTS["ifeo_hijacking"] + "\n")
        self.append(RESULTS["ifeo_entries"].format(count=len(ifeo.get('findings', []))) + "\n")
        self.append(RESULTS["suspicious_count"].format(count=len(ifeo.get('suspicious', []))) + "\n\n")
        
        if ifeo.get("suspicious"):
            self.append(RESULTS["ifeo_detected"] + "\n")
            for e in ifeo.get("suspicious", []):
                self.append(f"  Mục tiêu: {e.get('target')}\n")
                self.append(f"  Debugger: {e.get('debugger')}\n\n")
        
        # AppInit DLLs
        appinit = scans.get("appinit", {})
        status = RESULTS["appinit_enabled"] if appinit.get("enabled") else RESULTS["appinit_disabled"]
        self.append(RESULTS["appinit_dlls"].format(status=status) + "\n")
        if appinit.get("dlls"):
            self.append(f"DLLs: {', '.join(appinit.get('dlls', []))}\n")
        
        # Services
        services = scans.get("services", {})
        if services.get("suspicious"):
            self.append("\n" + RESULTS["suspicious_services"] + "\n")
            for s in services.get("suspicious", [])[:10]:
                self.append(f"  {s.get('name')}: {s.get('imagepath', '')[:60]}...\n")
