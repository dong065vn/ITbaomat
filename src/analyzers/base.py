"""
Base Analyzer class - Template pattern for all analyzers
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, List, Any, Optional
from pathlib import Path

from ..utils.logger import get_logger
from ..utils.sysinternals import SysinternalsWrapper


class BaseAnalyzer(ABC):
    """Base class for all security analyzers"""
    
    # Override in subclasses
    ANALYZER_NAME = "base"
    ANALYZER_DESCRIPTION = "Base analyzer"
    
    def __init__(self, sysinternals_path: str = "SysinternalsSuite"):
        self.sysinternals = SysinternalsWrapper(sysinternals_path)
        self.logger = get_logger(f"analyzer.{self.ANALYZER_NAME}")
        self._results: Dict[str, Any] = {}
    
    @abstractmethod
    def full_scan(self, **kwargs) -> Dict[str, Any]:
        """Run full scan - must be implemented by subclasses"""
        pass
    
    @abstractmethod
    def quick_scan(self, **kwargs) -> Dict[str, Any]:
        """Run quick scan - must be implemented by subclasses"""
        pass
    
    def _create_result(self, tool: str, **kwargs) -> Dict[str, Any]:
        """Create standardized result dict"""
        return {
            "tool": tool,
            "analyzer": self.ANALYZER_NAME,
            "timestamp": datetime.now().isoformat(),
            "success": True,
            "findings": [],
            "suspicious": [],
            "errors": [],
            **kwargs
        }
    
    def _add_finding(self, result: Dict, finding: Dict, is_suspicious: bool = False):
        """Add finding to result"""
        result["findings"].append(finding)
        if is_suspicious:
            result["suspicious"].append(finding)
    
    def _add_error(self, result: Dict, error: str):
        """Add error to result"""
        result["errors"].append(error)
        result["success"] = False
        self.logger.error(error)
    
    def _log_progress(self, step: int, total: int, message: str):
        """Log scan progress"""
        self.logger.info(f"[{step}/{total}] {message}")
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary of last scan results"""
        if not self._results:
            return {"error": "No scan results available"}
        
        total_findings = 0
        total_suspicious = 0
        
        for scan_name, result in self._results.get("scans", {}).items():
            total_findings += len(result.get("findings", []))
            total_suspicious += len(result.get("suspicious", []))
        
        return {
            "analyzer": self.ANALYZER_NAME,
            "timestamp": self._results.get("timestamp"),
            "total_findings": total_findings,
            "total_suspicious": total_suspicious,
            "scans_completed": len(self._results.get("scans", {}))
        }


class SuspiciousPatterns:
    """Common suspicious patterns used across analyzers"""
    
    # Suspicious file paths
    SUSPICIOUS_PATHS = [
        "\\temp\\", "\\tmp\\", "appdata\\local\\temp",
        "\\users\\public\\", "\\programdata\\",
        "\\windows\\temp\\", "$recycle.bin"
    ]
    
    # Suspicious process names
    SUSPICIOUS_PROCESSES = [
        "mimikatz", "pwdump", "procdump", "lazagne",
        "keylogger", "rat", "backdoor", "trojan",
        "cryptominer", "xmrig", "minergate"
    ]
    
    # Suspicious network ports
    SUSPICIOUS_PORTS = {
        4444: "Metasploit default",
        5555: "Android Debug Bridge / Backdoor",
        6666: "IRC Backdoor",
        6667: "IRC",
        31337: "Back Orifice",
        12345: "NetBus",
        27374: "SubSeven",
        1337: "ELITE ports / Backdoor",
    }
    
    # Suspicious file extensions
    SUSPICIOUS_EXTENSIONS = [
        '.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs', '.vbe',
        '.js', '.jse', '.ws', '.wsf', '.ps1', '.hta'
    ]
    
    # Ransomware extensions
    RANSOMWARE_EXTENSIONS = [
        ".locked", ".encrypted", ".crypto", ".crypt", ".enc",
        ".locky", ".cerber", ".zepto", ".wncry", ".wcry",
        ".dharma", ".wallet", ".onion", ".STOP", ".djvu"
    ]
    
    @classmethod
    def is_suspicious_path(cls, path: str) -> bool:
        """Check if path is suspicious"""
        path_lower = path.lower()
        return any(p in path_lower for p in cls.SUSPICIOUS_PATHS)
    
    @classmethod
    def is_suspicious_port(cls, port: int) -> Optional[str]:
        """Check if port is suspicious, return description if so"""
        return cls.SUSPICIOUS_PORTS.get(port)
    
    @classmethod
    def is_ransomware_extension(cls, filename: str) -> bool:
        """Check if file has ransomware extension"""
        return any(filename.lower().endswith(ext) for ext in cls.RANSOMWARE_EXTENSIONS)
