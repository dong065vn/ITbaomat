"""Virus Scanner Tab - Tab quét virus"""
import tkinter as tk
from tkinter import ttk, filedialog
from .base_tab import BaseTab
from ...styles import FONTS
from ....utils.lang import MSG, RESULTS, get_risk_text
from typing import Callable, Optional


class VirusTab(BaseTab):
    TAB_NAME = "Quét virus"
    TAB_ICON = "🦠"
    
    def __init__(self, parent, on_quick_scan: Callable = None, 
                 on_full_scan: Callable = None, on_custom_scan: Callable = None,
                 on_quarantine_all: Callable = None, **kwargs):
        self.on_quick_scan = on_quick_scan
        self.on_full_scan = on_full_scan
        self.on_custom_scan = on_custom_scan
        self.on_quarantine_all = on_quarantine_all
        super().__init__(parent, **kwargs)
    
    def _create_widgets(self):
        """Create virus scanner widgets / Tạo widget quét virus"""
        # Controls
        control_frame = ttk.Frame(self)
        control_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(
            control_frame,
            text=MSG["virus_scanner_title"],
            font=FONTS["heading"]
        ).pack(side='left')
        
        # Buttons
        btn_frame = ttk.Frame(self)
        btn_frame.pack(fill='x', padx=5, pady=5)
        
        self.quick_btn = ttk.Button(
            btn_frame, text=MSG["quick_virus_scan"],
            command=self._quick_scan
        )
        self.quick_btn.pack(side='left', padx=2)
        
        self.full_btn = ttk.Button(
            btn_frame, text=MSG["full_virus_scan"],
            command=self._full_scan
        )
        self.full_btn.pack(side='left', padx=2)
        
        self.custom_btn = ttk.Button(
            btn_frame, text=MSG["scan_folder"],
            command=self._custom_scan
        )
        self.custom_btn.pack(side='left', padx=2)
        
        ttk.Separator(btn_frame, orient='vertical').pack(side='left', fill='y', padx=10)
        
        self.quarantine_btn = ttk.Button(
            btn_frame, text=MSG["quarantine_all"],
            command=self._quarantine_all,
            state='disabled'
        )
        self.quarantine_btn.pack(side='left', padx=2)
        
        # Results area
        from tkinter import scrolledtext
        self.text_area = scrolledtext.ScrolledText(
            self,
            wrap=tk.WORD,
            font=FONTS["mono"]
        )
        self.text_area.pack(fill='both', expand=True, padx=5, pady=5)
    
    def _quick_scan(self):
        if self.on_quick_scan:
            self.on_quick_scan()
    
    def _full_scan(self):
        if self.on_full_scan:
            self.on_full_scan()
    
    def _custom_scan(self):
        path = filedialog.askdirectory(title=MSG["select_folder"])
        if path and self.on_custom_scan:
            self.on_custom_scan(path)
    
    def _quarantine_all(self):
        if self.on_quarantine_all:
            self.on_quarantine_all()
    
    def update_results(self, results: dict):
        """Update with virus scan results / Cập nhật kết quả quét virus"""
        self.clear()
        
        virus = results.get("module_results", {}).get("virus", {})
        scans = virus.get("scans", {})
        summary = virus.get("summary", {})
        
        self.append(RESULTS["virus_results"] + "\n\n")
        self.append(RESULTS["files_scanned"].format(count=summary.get('files_scanned', 0)) + "\n")
        self.append(RESULTS["threats_found"].format(count=summary.get('threats_found', 0)) + "\n")
        self.append(RESULTS["critical"].format(count=summary.get('critical', 0)) + "\n")
        self.append(RESULTS["high"].format(count=summary.get('high', 0)) + "\n")
        self.append(RESULTS["medium"].format(count=summary.get('medium', 0)) + "\n\n")
        
        # Infected files
        file_scan = scans.get("file_scan", {})
        infected = file_scan.get("infected_files", [])
        
        if infected:
            self.quarantine_btn.config(state='normal')
            self.append(RESULTS["infected_files"] + "\n")
            for f in infected:
                self.append(f"\n🦠 {f.get('path')}\n")
                risk_vn = get_risk_text(f.get('risk_level', 'unknown'))
                self.append(f"   Rủi ro: {risk_vn}\n")
                for t in f.get("threats", []):
                    self.append(f"   - {t.get('name')}: {t.get('type')}\n")
        else:
            self.append(RESULTS["no_infected"] + "\n")
    
    def enable_quarantine(self, enable: bool = True):
        """Enable/disable quarantine button / Bật/tắt nút cách ly"""
        self.quarantine_btn.config(state='normal' if enable else 'disabled')
