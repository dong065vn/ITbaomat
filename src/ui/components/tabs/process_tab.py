"""Process Tab - Tab tiến trình"""
from .base_tab import BaseTab
from ....utils.lang import RESULTS


class ProcessTab(BaseTab):
    TAB_NAME = "Tiến trình"
    TAB_ICON = "⚙️"
    
    def update_results(self, results: dict):
        """Update with process scan results / Cập nhật kết quả quét tiến trình"""
        self.clear()
        
        process = results.get("module_results", {}).get("process", {})
        scans = process.get("scans", {})
        
        # Process list
        procs = scans.get("processes", {})
        self.append(RESULTS["process_list"] + "\n")
        self.append(RESULTS["total_processes"].format(count=len(procs.get('findings', []))) + "\n")
        self.append(RESULTS["suspicious_count"].format(count=len(procs.get('suspicious', []))) + "\n\n")
        
        if procs.get("suspicious"):
            self.append(RESULTS["suspicious_processes"] + "\n")
            for p in procs.get("suspicious", []):
                self.append(f"  {p.get('name')} (PID: {p.get('pid')})\n")
            self.append("\n")
        
        # CPU usage
        cpu = scans.get("cpu_usage", {})
        self.append(RESULTS["cpu_usage"] + "\n")
        self.append(RESULTS["high_cpu"].format(count=len(cpu.get('findings', []))) + "\n")
        self.append(RESULTS["suspicious_cryptominer"].format(count=len(cpu.get('suspicious', []))) + "\n\n")
        
        if cpu.get("suspicious"):
            self.append(RESULTS["possible_cryptominers"] + "\n")
            for p in cpu.get("suspicious", []):
                self.append(f"  {p.get('name')}: {p.get('cpu_percent')}%\n")
            self.append("\n")
        
        # Handles
        handles = scans.get("handles", {})
        if handles.get("suspicious"):
            self.append(RESULTS["suspicious_handles"] + "\n")
            for h in handles.get("suspicious", [])[:10]:
                self.append(f"  {h.get('process')}: {h.get('path')}\n")
