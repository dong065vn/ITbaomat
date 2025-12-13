"""
Main Window - Application main GUI
Cửa sổ chính - Giao diện chính của ứng dụng
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
import webbrowser
from datetime import datetime
from typing import Optional

from .styles import COLORS, DIMENSIONS
from .components.header import Header
from .components.sidebar import Sidebar
from .components.status_bar import StatusBar
from .components.tabs import (
    LogTab, SummaryTab, NetworkTab, ProcessTab,
    RegistryTab, DiskTab, ThreatTab, VirusTab, QuarantineTab
)
from ..core.scanner import ScannerOrchestrator
from ..core.quarantine import QuarantineManager
from ..utils.admin import check_admin_rights
from ..utils.lang import UI, MSG, LOG, MODES
from ..reports.html_report import HTMLReportGenerator
from ..reports.text_report import TextReportGenerator


class MainWindow:
    """Main application window"""
    
    def __init__(self):
        self.root = tk.Tk()
        self._setup_window()
        
        # Check admin
        self.is_admin, admin_msg = check_admin_rights()
        
        # Initialize components
        self.scanner = ScannerOrchestrator()
        self.quarantine = QuarantineManager()
        self.html_reporter = HTMLReportGenerator()
        self.text_reporter = TextReportGenerator()
        
        # State
        self.scan_results: Optional[dict] = None
        self.is_scanning = False
        
        # Build UI
        self._create_ui()
        
        # Show admin warning
        if not self.is_admin:
            self._show_admin_warning()
    
    def _setup_window(self):
        """Configure main window / Cấu hình cửa sổ chính"""
        self.root.title(UI["app_title"])
        self.root.geometry(f"{DIMENSIONS['window_width']}x{DIMENSIONS['window_height']}")
        self.root.minsize(DIMENSIONS['min_width'], DIMENSIONS['min_height'])
        
        # Style
        style = ttk.Style()
        style.theme_use('clam')
    
    def _create_ui(self):
        """Create main UI layout"""
        # Header
        self.header = Header(self.root)
        self.header.pack(fill='x')
        
        # Main container
        main = ttk.PanedWindow(self.root, orient='horizontal')
        main.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Sidebar
        self.sidebar = Sidebar(
            main,
            on_scan=self._start_scan,
            on_stop=self._stop_scan,
            on_report_html=self._generate_html_report,
            on_report_text=self._generate_text_report,
            is_admin=self.is_admin
        )
        main.add(self.sidebar, weight=0)
        
        # Notebook (tabs)
        right_frame = ttk.Frame(main)
        main.add(right_frame, weight=1)
        
        self.notebook = ttk.Notebook(right_frame)
        self.notebook.pack(fill='both', expand=True)
        
        self._create_tabs()
        
        # Status bar
        self.status_bar = StatusBar(self.root)
        self.status_bar.pack(side='bottom', fill='x')
    
    def _create_tabs(self):
        """Create notebook tabs"""
        # Log tab
        self.log_tab = LogTab(self.notebook)
        self.notebook.add(self.log_tab, text=LogTab.get_tab_title())
        
        # Summary tab
        self.summary_tab = SummaryTab(self.notebook)
        self.notebook.add(self.summary_tab, text=SummaryTab.get_tab_title())
        
        # Network tab
        self.network_tab = NetworkTab(self.notebook)
        self.notebook.add(self.network_tab, text=NetworkTab.get_tab_title())
        
        # Process tab
        self.process_tab = ProcessTab(self.notebook)
        self.notebook.add(self.process_tab, text=ProcessTab.get_tab_title())
        
        # Registry tab
        self.registry_tab = RegistryTab(self.notebook)
        self.notebook.add(self.registry_tab, text=RegistryTab.get_tab_title())
        
        # Disk tab
        self.disk_tab = DiskTab(self.notebook)
        self.notebook.add(self.disk_tab, text=DiskTab.get_tab_title())
        
        # Threat tab
        self.threat_tab = ThreatTab(self.notebook)
        self.notebook.add(self.threat_tab, text=ThreatTab.get_tab_title())
        
        # Virus tab
        self.virus_tab = VirusTab(
            self.notebook,
            on_quick_scan=self._virus_quick_scan,
            on_full_scan=self._virus_full_scan,
            on_custom_scan=self._virus_custom_scan,
            on_quarantine_all=self._quarantine_all
        )
        self.notebook.add(self.virus_tab, text=VirusTab.get_tab_title())
        
        # Quarantine tab
        self.quarantine_tab = QuarantineTab(self.notebook, self.quarantine)
        self.notebook.add(self.quarantine_tab, text=QuarantineTab.get_tab_title())
    
    def _show_admin_warning(self):
        """Show admin rights warning / Hiển thị cảnh báo quyền admin"""
        messagebox.showwarning(
            MSG["admin_warning_title"],
            MSG["admin_warning"]
        )
    
    def _start_scan(self, mode: str, modules: list = None, target: str = None):
        """Start security scan / Bắt đầu quét bảo mật"""
        if self.is_scanning:
            messagebox.showwarning("Cảnh báo", MSG["scan_already_running"])
            return
        
        # Clear previous results
        self._clear_tabs()
        
        # Update UI
        self.is_scanning = True
        self.sidebar.set_scanning(True)
        self.status_bar.start_progress()
        
        # Log start
        self.log_tab.log("=" * 60)
        self.log_tab.log(UI["app_title"])
        self.log_tab.log("=" * 60)
        mode_text = MODES.get(mode, mode.upper())
        self.log_tab.log(f"Chế độ: {mode_text}")
        if target:
            self.log_tab.log(f"Mục tiêu: {target}")
        
        # Run in thread
        thread = threading.Thread(
            target=self._run_scan,
            args=(mode, modules, target)
        )
        thread.daemon = True
        thread.start()
    
    def _run_scan(self, mode: str, modules: list, target: str):
        """Run scan in background thread"""
        try:
            def progress_callback(current, total, module, status):
                self.root.after(0, lambda: self._update_progress(current, total, module, status))
            
            self.scan_results = self.scanner.scan(
                mode=mode,
                modules=modules,
                target_path=target,
                progress_callback=progress_callback
            )
            
            # Update UI on main thread
            self.root.after(0, self._scan_completed)
            
        except Exception as e:
            self.root.after(0, lambda: self._scan_error(str(e)))
    
    def _update_progress(self, current: int, total: int, module: str, status: str):
        """Update progress in UI / Cập nhật tiến trình trong UI"""
        status_vn = "đang chạy" if status == "running" else "hoàn tất"
        self.log_tab.log(f"[{current}/{total}] {module}: {status_vn}")
        self.status_bar.set_status(f"Đang quét {module}... ({current}/{total})")
    
    def _scan_completed(self):
        """Handle scan completion / Xử lý khi quét hoàn tất"""
        self.is_scanning = False
        self.sidebar.set_scanning(False)
        self.status_bar.stop_progress()
        self.status_bar.set_status(UI["scan_completed"])
        
        self.log_tab.log("=" * 60)
        self.log_tab.log(MSG["scan_completed"])
        self.log_tab.log("=" * 60)
        
        # Update all tabs
        self._update_tabs()
        
        # Show completion dialog
        self._show_completion_dialog()
    
    def _scan_error(self, error: str):
        """Handle scan error / Xử lý lỗi quét"""
        self.is_scanning = False
        self.sidebar.set_scanning(False)
        self.status_bar.stop_progress()
        self.status_bar.set_status(f"Lỗi: {error}")
        
        self.log_tab.log(MSG["scan_error"].format(error=error))
        messagebox.showerror("Lỗi quét", f"Đã xảy ra lỗi:\n{error}")
    
    def _stop_scan(self):
        """Stop current scan / Dừng quét hiện tại"""
        self.scanner.stop_scan()
        self.is_scanning = False
        self.sidebar.set_scanning(False)
        self.status_bar.stop_progress()
        self.status_bar.set_status(UI["scan_stopped"])
        self.log_tab.log(MSG["scan_stopped_by_user"])
    
    def _clear_tabs(self):
        """Clear all tab content"""
        self.log_tab.clear()
        self.summary_tab.clear()
        self.network_tab.clear()
        self.process_tab.clear()
        self.registry_tab.clear()
        self.disk_tab.clear()
        self.threat_tab.clear()
        self.virus_tab.clear()
    
    def _update_tabs(self):
        """Update all tabs with results"""
        if not self.scan_results:
            return
        
        self.summary_tab.update_results(self.scan_results)
        self.network_tab.update_results(self.scan_results)
        self.process_tab.update_results(self.scan_results)
        self.registry_tab.update_results(self.scan_results)
        self.disk_tab.update_results(self.scan_results)
        self.threat_tab.update_results(self.scan_results)
        self.virus_tab.update_results(self.scan_results)
        self.quarantine_tab.refresh()
    
    def _show_completion_dialog(self):
        """Show scan completion dialog / Hiển thị hộp thoại hoàn tất"""
        if not self.scan_results:
            return
        
        analysis = self.scan_results.get("analysis", {})
        risk = analysis.get("overall_risk", "unknown").upper()
        counts = analysis.get("threat_count", {})
        
        from ..utils.lang import get_risk_text
        risk_vn = get_risk_text(risk)
        
        msg = MSG["scan_complete_msg"].format(
            risk=risk_vn,
            critical=counts.get('critical', 0),
            high=counts.get('high', 0),
            medium=counts.get('medium', 0),
            low=counts.get('low', 0)
        )
        
        if counts.get('critical', 0) > 0 or counts.get('high', 0) > 0:
            messagebox.showwarning(MSG["scan_complete_threats"], msg)
        else:
            messagebox.showinfo(MSG["scan_complete_title"], msg)
    
    def _generate_html_report(self):
        """Generate HTML report / Tạo báo cáo HTML"""
        if not self.scan_results:
            messagebox.showwarning("Cảnh báo", MSG["no_results"])
            return
        
        try:
            report_path = self.html_reporter.generate(self.scan_results)
            if messagebox.askyesno("Báo cáo đã tạo", 
                                   MSG["report_open_browser"].format(path=report_path)):
                webbrowser.open(report_path)
        except Exception as e:
            messagebox.showerror("Lỗi", MSG["report_error"].format(error=e))
    
    def _generate_text_report(self):
        """Generate text report / Tạo báo cáo text"""
        if not self.scan_results:
            messagebox.showwarning("Cảnh báo", MSG["no_results"])
            return
        
        try:
            report_path = self.text_reporter.generate(self.scan_results)
            messagebox.showinfo("Báo cáo đã tạo", MSG["report_saved"].format(path=report_path))
        except Exception as e:
            messagebox.showerror("Lỗi", MSG["report_error"].format(error=e))
    
    def _virus_quick_scan(self):
        """Quick virus scan"""
        self._start_scan("quick", ["virus"], None)
    
    def _virus_full_scan(self):
        """Full virus scan"""
        self._start_scan("deep", ["virus"], None)
    
    def _virus_custom_scan(self, path: str):
        """Custom path virus scan"""
        self._start_scan("deep", ["virus"], path)
    
    def _quarantine_all(self):
        """Quarantine all detected threats / Cách ly tất cả mối đe dọa"""
        if not self.scan_results:
            return
        
        virus_results = self.scan_results.get("module_results", {}).get("virus", {})
        infected = virus_results.get("scans", {}).get("file_scan", {}).get("infected_files", [])
        
        if not infected:
            messagebox.showinfo("Thông tin", MSG["no_infected"])
            return
        
        if messagebox.askyesno("Xác nhận", MSG["confirm_quarantine"].format(count=len(infected))):
            success = 0
            for f in infected:
                result = self.quarantine.quarantine(f.get("path"), f.get("threats"))
                if result.get("success"):
                    success += 1
            
            messagebox.showinfo("Hoàn tất", MSG["quarantine_complete"].format(success=success, total=len(infected)))
            self.quarantine_tab.refresh()
    
    def run(self):
        """Start the application"""
        self.root.mainloop()
