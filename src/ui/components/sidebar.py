"""
Sidebar Component - Scan controls and status
Thanh bên - Điều khiển quét và trạng thái
"""

import tkinter as tk
from tkinter import ttk, filedialog
from typing import Callable, Optional
from ..styles import COLORS, FONTS
from ...utils.lang import UI


class Sidebar(ttk.Frame):
    """Left sidebar with scan controls / Thanh bên trái với điều khiển quét"""
    
    def __init__(
        self,
        parent,
        on_scan: Callable,
        on_stop: Callable,
        on_report_html: Callable,
        on_report_text: Callable,
        is_admin: bool = False,
        **kwargs
    ):
        super().__init__(parent, **kwargs)
        
        self.on_scan = on_scan
        self.on_stop = on_stop
        self.on_report_html = on_report_html
        self.on_report_text = on_report_text
        self.is_admin = is_admin
        
        self._create_widgets()
    
    def _create_widgets(self):
        """Create sidebar widgets / Tạo các widget thanh bên"""
        # Scan Mode Selection
        mode_frame = ttk.LabelFrame(self, text=UI["scan_mode"], padding=10)
        mode_frame.pack(fill='x', pady=(0, 10))
        
        self.scan_mode = tk.StringVar(value="quick")
        
        modes = [
            (UI["quick_scan"], "quick"),
            (UI["full_scan"], "full"),
            (UI["deep_scan"], "deep"),
            (UI["custom_scan"], "custom")
        ]
        
        for text, value in modes:
            ttk.Radiobutton(
                mode_frame,
                text=text,
                value=value,
                variable=self.scan_mode,
                command=self._on_mode_change
            ).pack(anchor='w', pady=2)
        
        # Module Selection (for custom scan)
        self.modules_frame = ttk.LabelFrame(self, text=UI["modules"], padding=5)
        
        self.modules = {
            "network": tk.BooleanVar(value=True),
            "process": tk.BooleanVar(value=True),
            "registry": tk.BooleanVar(value=True),
            "disk": tk.BooleanVar(value=True),
            "virus": tk.BooleanVar(value=False),
        }
        
        module_labels = {
            "network": UI["network_analysis"],
            "process": UI["process_analysis"],
            "registry": UI["registry_analysis"],
            "disk": UI["disk_analysis"],
            "virus": UI["virus_scanner"],
        }
        
        for key, var in self.modules.items():
            ttk.Checkbutton(
                self.modules_frame,
                text=module_labels[key],
                variable=var
            ).pack(anchor='w', pady=2)
        
        # Target Path
        path_frame = ttk.LabelFrame(self, text=UI["target_path"], padding=10)
        path_frame.pack(fill='x', pady=(0, 10))
        
        self.target_path = tk.StringVar()
        ttk.Entry(path_frame, textvariable=self.target_path).pack(fill='x', pady=(0, 5))
        ttk.Button(path_frame, text=UI["browse"], command=self._browse_path).pack(fill='x')
        tk.Label(
            path_frame,
            text=UI["empty_scan_system"],
            font=FONTS["small"],
            fg=COLORS["gray"]
        ).pack()
        
        # Action Buttons
        btn_frame = ttk.LabelFrame(self, text=UI["controls"], padding=10)
        btn_frame.pack(fill='x', pady=(0, 10))
        
        self.scan_btn = ttk.Button(
            btn_frame,
            text=UI["start_scan"],
            command=self._start_scan
        )
        self.scan_btn.pack(fill='x', pady=2)
        
        self.stop_btn = ttk.Button(
            btn_frame,
            text=UI["stop"],
            command=self.on_stop,
            state='disabled'
        )
        self.stop_btn.pack(fill='x', pady=2)
        
        ttk.Separator(btn_frame).pack(fill='x', pady=10)
        
        self.html_btn = ttk.Button(
            btn_frame,
            text=UI["html_report"],
            command=self.on_report_html,
            state='disabled'
        )
        self.html_btn.pack(fill='x', pady=2)
        
        self.txt_btn = ttk.Button(
            btn_frame,
            text=UI["text_report"],
            command=self.on_report_text,
            state='disabled'
        )
        self.txt_btn.pack(fill='x', pady=2)
        
        # Status
        status_frame = ttk.LabelFrame(self, text=UI["status"], padding=10)
        status_frame.pack(fill='both', expand=True, pady=(0, 10))
        
        admin_text = UI["admin"] if self.is_admin else UI["no_admin"]
        ttk.Label(status_frame, text=admin_text).pack(anchor='w')
        ttk.Label(status_frame, text=UI["sysinternals_ready"]).pack(anchor='w')
        ttk.Label(status_frame, text=UI["version_info"]).pack(anchor='w')
        
        # Version info
        version_label = tk.Label(
            status_frame,
            text=UI["new_features"],
            font=FONTS["small"],
            fg=COLORS["primary"],
            justify='left'
        )
        version_label.pack(anchor='w', pady=(10, 0))
    
    def _on_mode_change(self):
        """Handle scan mode change"""
        if self.scan_mode.get() == "custom":
            self.modules_frame.pack(fill='x', pady=(0, 10), after=self.master.children[list(self.master.children.keys())[0]])
        else:
            self.modules_frame.pack_forget()
    
    def _browse_path(self):
        """Browse for target path / Duyệt đường dẫn mục tiêu"""
        path = filedialog.askdirectory(title="Chọn thư mục để quét")
        if path:
            self.target_path.set(path)
    
    def _start_scan(self):
        """Start scan with current settings"""
        mode = self.scan_mode.get()
        target = self.target_path.get() or None
        
        # Get selected modules for custom scan
        modules = None
        if mode == "custom":
            modules = [k for k, v in self.modules.items() if v.get()]
        
        self.on_scan(mode, modules, target)
    
    def set_scanning(self, is_scanning: bool):
        """Update UI for scanning state"""
        if is_scanning:
            self.scan_btn.config(state='disabled')
            self.stop_btn.config(state='normal')
            self.html_btn.config(state='disabled')
            self.txt_btn.config(state='disabled')
        else:
            self.scan_btn.config(state='normal')
            self.stop_btn.config(state='disabled')
            self.html_btn.config(state='normal')
            self.txt_btn.config(state='normal')
    
    def get_scan_config(self) -> dict:
        """Get current scan configuration"""
        return {
            "mode": self.scan_mode.get(),
            "target_path": self.target_path.get() or None,
            "modules": [k for k, v in self.modules.items() if v.get()] if self.scan_mode.get() == "custom" else None
        }
