"""Disk Tab - Tab ổ đĩa"""
from .base_tab import BaseTab
from ....utils.lang import RESULTS, get_risk_text


class DiskTab(BaseTab):
    TAB_NAME = "Ổ đĩa"
    TAB_ICON = "💾"
    
    def update_results(self, results: dict):
        """Update with disk scan results / Cập nhật kết quả quét ổ đĩa"""
        self.clear()
        
        disk = results.get("module_results", {}).get("disk", {})
        scans = disk.get("scans", {})
        
        # Ransomware
        ransom = scans.get("ransomware", {})
        risk = ransom.get("risk_level", "LOW")
        risk_vn = get_risk_text(risk)
        self.append(RESULTS["ransomware_check"].format(risk=risk_vn) + "\n")
        
        if risk == "CRITICAL":
            self.append(RESULTS["ransomware_detected"] + "\n\n")
            for f in ransom.get("suspicious", [])[:10]:
                self.append(f"  {f.get('type')}: {f.get('path')}\n")
            self.append("\n")
        else:
            self.append(RESULTS["no_ransomware"] + "\n\n")
        
        # Recent files
        recent = scans.get("recent_files", {})
        self.append(RESULTS["recent_files"] + "\n")
        self.append(RESULTS["files_modified"].format(
            hours=recent.get('hours', 24),
            count=recent.get('total_recent_files', 0)
        ) + "\n")
        
        if recent.get("mass_modification"):
            self.append(RESULTS["mass_modification"] + "\n")
        self.append("\n")
        
        # ADS
        ads = scans.get("ads", {})
        self.append(RESULTS["ads_title"] + "\n")
        self.append(RESULTS["total_ads"].format(count=len(ads.get('findings', []))) + "\n")
        self.append(RESULTS["suspicious_count"].format(count=len(ads.get('suspicious', []))) + "\n\n")
        
        if ads.get("suspicious"):
            self.append(RESULTS["suspicious_ads"] + "\n")
            for a in ads.get("suspicious", [])[:10]:
                self.append(f"  {a.get('file')}:{a.get('stream')}\n")
            self.append("\n")
        
        # Suspicious locations
        susp = scans.get("suspicious_locations", {})
        if susp.get("suspicious"):
            self.append(RESULTS["suspicious_locations"] + "\n")
            for f in susp.get("suspicious", [])[:10]:
                self.append(f"  {f.get('path')}\n")
