"""
Status Bar Component - Thanh trạng thái
"""

import tkinter as tk
from tkinter import ttk
from ..styles import COLORS
from ...utils.lang import UI


class StatusBar(tk.Frame):
    """Bottom status bar with progress indicator / Thanh trạng thái với chỉ báo tiến trình"""
    
    def __init__(self, parent, **kwargs):
        super().__init__(parent, **kwargs)
        self._create_widgets()
    
    def _create_widgets(self):
        """Create status bar widgets / Tạo các widget thanh trạng thái"""
        # Progress bar
        self.progress = ttk.Progressbar(self, mode='indeterminate')
        self.progress.pack(side='top', fill='x')
        
        # Status label
        self.status_label = ttk.Label(
            self,
            text=UI["ready"],
            relief=tk.SUNKEN,
            anchor=tk.W
        )
        self.status_label.pack(side='bottom', fill='x')
    
    def set_status(self, message: str):
        """Update status message"""
        self.status_label.config(text=message)
    
    def start_progress(self):
        """Start progress animation"""
        self.progress.start()
    
    def stop_progress(self):
        """Stop progress animation"""
        self.progress.stop()
    
    def set_progress(self, value: int, maximum: int = 100):
        """Set determinate progress"""
        self.progress.config(mode='determinate', maximum=maximum, value=value)
