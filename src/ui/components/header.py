"""
Header Component - Thành phần tiêu đề
"""

import tkinter as tk
from ..styles import COLORS, FONTS
from ...utils.lang import UI


class Header(tk.Frame):
    """Application header with title and subtitle / Tiêu đề ứng dụng"""
    
    def __init__(self, parent, **kwargs):
        super().__init__(parent, bg=COLORS["primary"], height=80, **kwargs)
        self.pack_propagate(False)
        self._create_widgets()
    
    def _create_widgets(self):
        """Create header widgets / Tạo các widget tiêu đề"""
        # Title
        self.title_label = tk.Label(
            self,
            text=UI["header_title"],
            font=FONTS["title"],
            bg=COLORS["primary"],
            fg=COLORS["white"]
        )
        self.title_label.pack(pady=(15, 5))
        
        # Subtitle
        self.subtitle_label = tk.Label(
            self,
            text=UI["app_subtitle"],
            font=FONTS["small"],
            bg=COLORS["primary"],
            fg=COLORS["white"]
        )
        self.subtitle_label.pack()
    
    def set_title(self, title: str):
        """Update title text"""
        self.title_label.config(text=title)
    
    def set_subtitle(self, subtitle: str):
        """Update subtitle text"""
        self.subtitle_label.config(text=subtitle)
