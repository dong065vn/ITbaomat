"""Threat Tab - Tab mối đe dọa"""
import tkinter as tk
from .base_tab import BaseTab
from ...styles import FONTS, get_risk_emoji
from ....utils.lang import RESULTS, get_threat_text


class ThreatTab(BaseTab):
    TAB_NAME = "Mối đe dọa"
    TAB_ICON = "⚠️"
    
    def _create_widgets(self):
        """Create threat display widgets / Tạo widget hiển thị mối đe dọa"""
        from tkinter import scrolledtext
        self.text_area = scrolledtext.ScrolledText(
            self,
            wrap=tk.WORD,
            font=FONTS["body"]
        )
        self.text_area.pack(fill='both', expand=True)
    
    def update_results(self, results: dict):
        """Update with threat analysis / Cập nhật phân tích mối đe dọa"""
        self.clear()
        
        analysis = results.get("analysis", {})
        threats = analysis.get("threats", [])
        
        self.append("=" * 60 + "\n")
        self.append(RESULTS["detected_threats"] + "\n")
        self.append("=" * 60 + "\n\n")
        
        if not threats:
            self.append(RESULTS["no_threats"] + "\n\n")
            self.append(RESULTS["system_clean"] + "\n")
            self.append(RESULTS["follow_best_practices"] + "\n")
            return
        
        # Group by severity
        critical = [t for t in threats if t.get("severity") == "critical"]
        high = [t for t in threats if t.get("severity") == "high"]
        medium = [t for t in threats if t.get("severity") == "medium"]
        
        if critical:
            self.append(RESULTS["critical_threats"] + "\n")
            self.append("-" * 40 + "\n")
            for t in critical:
                self._display_threat(t)
            self.append("\n")
        
        if high:
            self.append(RESULTS["high_severity"] + "\n")
            self.append("-" * 40 + "\n")
            for t in high:
                self._display_threat(t)
            self.append("\n")
        
        if medium:
            self.append(RESULTS["medium_severity"] + "\n")
            self.append("-" * 40 + "\n")
            for t in medium[:10]:  # Limit display
                self._display_threat(t)
        
        # Immediate actions
        actions = analysis.get("immediate_actions", [])
        if actions:
            self.append("\n" + "=" * 60 + "\n")
            self.append(RESULTS["immediate_actions"] + "\n")
            self.append("=" * 60 + "\n\n")
            for action in actions:
                self.append(f"⚡ {action.get('action')}\n")
                self.append(f"   Lý do: {action.get('reason')}\n\n")
    
    def _display_threat(self, threat: dict):
        """Display single threat / Hiển thị một mối đe dọa"""
        emoji = get_risk_emoji(threat.get("severity", "medium"))
        self.append(f"\n{emoji} {threat.get('title')}\n")
        threat_type = get_threat_text(threat.get('type', ''))
        self.append(f"   Loại: {threat_type}\n")
        self.append(f"   Module: {threat.get('module', 'không xác định')}\n")
        
        # Show remediation if available
        threat_info = threat.get("threat_info", {})
        if threat_info.get("remediation"):
            self.append(RESULTS["quick_fix"])
            first_step = threat_info["remediation"][0]
            self.append(f"{first_step.get('action')}\n")
