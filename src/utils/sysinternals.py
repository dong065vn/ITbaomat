"""
Sysinternals Suite wrapper
"""

import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from .logger import get_logger

logger = get_logger(__name__)


class SysinternalsWrapper:
    """Wrapper for Sysinternals tools execution"""
    
    def __init__(self, suite_path: str = "SysinternalsSuite"):
        self.suite_path = Path(suite_path)
        self._tools_cache: Dict[str, Path] = {}
        self._verify_suite()
    
    def _verify_suite(self) -> bool:
        """Verify Sysinternals Suite exists"""
        if not self.suite_path.exists():
            logger.warning(f"Sysinternals Suite not found at {self.suite_path}")
            return False
        return True
    
    def get_tool(self, name: str, prefer_64bit: bool = True) -> Optional[Path]:
        """Get path to a Sysinternals tool"""
        if name in self._tools_cache:
            return self._tools_cache[name]
        
        # Try 64-bit first
        if prefer_64bit:
            tool_path = self.suite_path / f"{name}64.exe"
            if tool_path.exists():
                self._tools_cache[name] = tool_path
                return tool_path
        
        # Fallback to 32-bit
        tool_path = self.suite_path / f"{name}.exe"
        if tool_path.exists():
            self._tools_cache[name] = tool_path
            return tool_path
        
        logger.warning(f"Tool not found: {name}")
        return None
    
    def run_tool(
        self,
        name: str,
        args: List[str] = None,
        timeout: int = 120,
        accept_eula: bool = True
    ) -> Tuple[bool, str, str]:
        """
        Run a Sysinternals tool
        
        Returns:
            Tuple of (success, stdout, stderr)
        """
        tool_path = self.get_tool(name)
        if not tool_path:
            return False, "", f"Tool not found: {name}"
        
        cmd = [str(tool_path)]
        if accept_eula:
            cmd.append("-accepteula")
        if args:
            cmd.extend(args)
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                errors='replace'
            )
            return True, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return False, "", f"Timeout after {timeout}s"
        except Exception as e:
            return False, "", str(e)
