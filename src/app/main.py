"""
Application Entry Point
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.ui.main_window import MainWindow


def main():
    """Main entry point"""
    app = MainWindow()
    app.run()


if __name__ == "__main__":
    main()
