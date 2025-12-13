"""
Admin rights checker
"""

import platform
from typing import Tuple


def check_admin_rights() -> Tuple[bool, str]:
    """
    Check if running with administrator privileges
    
    Returns:
        Tuple of (is_admin, message)
    """
    if platform.system() != 'Windows':
        return False, "This tool requires Windows"
    
    try:
        import ctypes
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        if is_admin:
            return True, "Running with Administrator privileges"
        return False, "Not running as Administrator - some features limited"
    except Exception as e:
        return False, f"Could not check admin rights: {e}"
