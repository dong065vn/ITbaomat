"""
Base Tab Component
"""

import tkinter as tk
from tkinter import ttk, scrolledtext
from ...styles import FONTS, COLORS


class BaseTab(ttk.Frame):
    """Base class for all tabs"""
    
    TAB_NAME = "Base"
    TAB_ICON = "📋"
    
    def __init__(self, parent, **kwargs):
        super().__init__(parent, **kwargs)
        self._create_widgets()
    
    def _create_widgets(self):
        """Create tab widgets - override in subclasses"""
        self.text_area = scrolledtext.ScrolledText(
            self,
            wrap=tk.WORD,
            font=FONTS["mono"],
            bg=COLORS["bg_dark"],
            fg=COLORS["text_light"]
        )
        self.text_area.pack(fill='both', expand=True)
    
    def clear(self):
        """Clear tab content"""
        self.text_area.delete(1.0, tk.END)
    
    def append(self, text: str):
        """Append text to tab"""
        self.text_area.insert(tk.END, text)
        self.text_area.see(tk.END)
    
    def set_content(self, text: str):
        """Set tab content"""
        self.clear()
        self.append(text)
    
    def update_results(self, results: dict):
        """Update tab with scan results - override in subclasses"""
        pass
    
    @classmethod
    def get_tab_title(cls) -> str:
        """Get tab title with icon"""
        return f"{cls.TAB_ICON} {cls.TAB_NAME}"
