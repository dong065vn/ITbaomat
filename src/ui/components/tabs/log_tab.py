"""Log Tab - Tab nhật ký"""
from .base_tab import BaseTab
from ....utils.lang import UI


class LogTab(BaseTab):
    TAB_NAME = "Nhật ký quét"
    TAB_ICON = "📋"
    
    def log(self, message: str):
        """Add log message with timestamp / Thêm thông báo nhật ký với thời gian"""
        from datetime import datetime
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.append(f"[{timestamp}] {message}\n")
