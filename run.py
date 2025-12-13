#!/usr/bin/env python3
"""
Sysinternals Security Scanner v3.0
Trình quét bảo mật Sysinternals v3.0
Quick launcher script - Script khởi chạy nhanh
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.ui.main_window import MainWindow


def main():
    """Launch the application / Khởi chạy ứng dụng"""
    print("🛡️ Đang khởi động Trình quét bảo mật Sysinternals v3.0...")
    print("🛡️ Starting Sysinternals Security Scanner v3.0...")
    app = MainWindow()
    app.run()


if __name__ == "__main__":
    main()
