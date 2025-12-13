"""Summary Tab - Tab tổng quan"""
import tkinter as tk
from .base_tab import BaseTab
from ...styles import FONTS, get_risk_emoji
from ....utils.lang import RESULTS, get_risk_text


class SummaryTab(BaseTab):
    TAB_NAME = "Tổng quan"
    TAB_ICON = "📊"
    
    def _create_widgets(self):
        """Create summary widgets / Tạo widget tổng quan"""
        from tkinter import scrolledtext
        self.text_area = scrolledtext.ScrolledText(
            self,
            wrap=tk.WORD,
            font=FONTS["body"]
        )
        self.text_area.pack(fill='both', expand=True)
    
    def update_results(self, results: dict):
        """Update with analysis results / Cập nhật kết quả phân tích"""
        self.clear()
        
        analysis = results.get("analysis", {})
        
        self.append("=" * 60 + "\n")
        self.append(RESULTS["summary_title"] + "\n")
        self.append("=" * 60 + "\n\n")
        
        # Risk level
        risk = analysis.get("overall_risk", "unknown")
        emoji = get_risk_emoji(risk.lower())
        risk_vn = get_risk_text(risk)
        self.append(RESULTS["overall_risk"].format(emoji=emoji, risk=risk_vn) + "\n\n")
        
        # Threat counts
        counts = analysis.get("threat_count", {})
        self.append(RESULTS["threat_stats"] + "\n")
        self.append(RESULTS["critical"].format(count=counts.get('critical', 0)) + "\n")
        self.append(RESULTS["high"].format(count=counts.get('high', 0)) + "\n")
        self.append(RESULTS["medium"].format(count=counts.get('medium', 0)) + "\n")
        self.append(RESULTS["low"].format(count=counts.get('low', 0)) + "\n\n")
        
        # Modules run
        self.append(RESULTS["modules_completed"] + "\n")
        for module in results.get("modules_run", []):
            self.append(f"  ✅ {module.upper()}\n")
        
        # Critical findings
        critical = analysis.get("critical_findings", [])
        if critical:
            self.append("\n" + RESULTS["critical_findings"] + "\n")
            for finding in critical:
                self.append(f"  ⚠️ {finding}\n")
        
        # Scan time
        self.append("\n" + RESULTS["scan_start"].format(time=results.get('scan_start', 'N/A')) + "\n")
        self.append(RESULTS["scan_end"].format(time=results.get('scan_end', 'N/A')) + "\n")
