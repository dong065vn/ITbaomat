"""
Scanner Orchestrator - Coordinates all analyzers
Điều phối quét - Phối hợp tất cả các bộ phân tích
"""

from datetime import datetime
from typing import Dict, List, Optional, Callable
from ..analyzers import (
    NetworkAnalyzer, ProcessAnalyzer, RegistryAnalyzer,
    DiskAnalyzer, VirusScanner
)
from ..utils.logger import get_logger
from .threat_engine import ThreatEngine


class ScannerOrchestrator:
    """Orchestrates all security scans / Điều phối tất cả các quét bảo mật"""
    
    SCAN_MODES = {
        "quick": {
            "modules": ["network", "process"],
            "description": "Quét nhanh (2-5 phút)",
            "deep": False
        },
        "full": {
            "modules": ["network", "process", "registry", "disk"],
            "description": "Quét đầy đủ (10-30 phút)",
            "deep": False
        },
        "deep": {
            "modules": ["network", "process", "registry", "disk", "virus"],
            "description": "Quét sâu pháp y (30-60 phút)",
            "deep": True
        }
    }
    
    def __init__(self, sysinternals_path: str = "SysinternalsSuite"):
        self.logger = get_logger("scanner.orchestrator")
        
        # Initialize analyzers
        self.analyzers = {
            "network": NetworkAnalyzer(sysinternals_path),
            "process": ProcessAnalyzer(sysinternals_path),
            "registry": RegistryAnalyzer(sysinternals_path),
            "disk": DiskAnalyzer(sysinternals_path),
            "virus": VirusScanner(sysinternals_path),
        }
        
        self.threat_engine = ThreatEngine()
        self.results: Dict = {}
        self.is_scanning = False
    
    def scan(
        self,
        mode: str = "quick",
        modules: List[str] = None,
        target_path: str = None,
        progress_callback: Callable = None
    ) -> Dict:
        """
        Run security scan
        
        Args:
            mode: Scan mode (quick/full/deep)
            modules: Override modules to run
            target_path: Specific path to scan
            progress_callback: Callback for progress updates
        """
        if self.is_scanning:
            return {"error": "Scan already in progress"}
        
        self.is_scanning = True
        mode_names = {"quick": "nhanh", "full": "đầy đủ", "deep": "sâu"}
        self.logger.info(f"Đang bắt đầu quét {mode_names.get(mode, mode)}...")
        
        # Determine modules
        if modules is None:
            mode_config = self.SCAN_MODES.get(mode, self.SCAN_MODES["quick"])
            modules = mode_config["modules"]
            deep = mode_config["deep"]
        else:
            deep = mode == "deep"
        
        self.results = {
            "scan_mode": mode,
            "scan_start": datetime.now().isoformat(),
            "scan_end": None,
            "modules_run": modules,
            "target_path": target_path,
            "module_results": {},
            "analysis": None
        }
        
        total_modules = len(modules)
        
        try:
            for i, module_name in enumerate(modules, 1):
                if module_name not in self.analyzers:
                    self.logger.warning(f"Module không xác định: {module_name}")
                    continue
                
                # Progress callback
                if progress_callback:
                    progress_callback(i, total_modules, module_name, "running")
                
                module_names_vn = {
                    "network": "mạng", "process": "tiến trình", 
                    "registry": "registry", "disk": "ổ đĩa", "virus": "virus"
                }
                self.logger.info(f"[{i}/{total_modules}] Đang chạy bộ phân tích {module_names_vn.get(module_name, module_name)}...")
                
                analyzer = self.analyzers[module_name]
                
                # Run appropriate scan
                if deep:
                    if module_name == "disk" and target_path:
                        result = analyzer.full_scan(paths=[target_path])
                    elif module_name == "virus" and target_path:
                        result = analyzer.full_scan(paths=[target_path])
                    else:
                        result = analyzer.full_scan()
                else:
                    result = analyzer.quick_scan()
                
                self.results["module_results"][module_name] = result
                
                if progress_callback:
                    progress_callback(i, total_modules, module_name, "completed")
            
            # Analyze results
            self.logger.info("Đang phân tích kết quả...")
            self.results["analysis"] = self.threat_engine.analyze(self.results["module_results"])
            
            self.results["scan_end"] = datetime.now().isoformat()
            self.logger.info("Quét hoàn tất!")
            
        except Exception as e:
            self.logger.error(f"Lỗi quét: {e}")
            self.results["error"] = str(e)
        finally:
            self.is_scanning = False
        
        return self.results
    
    def get_summary(self) -> Dict:
        """Get scan summary"""
        if not self.results:
            return {"error": "No scan results"}
        
        analysis = self.results.get("analysis", {})
        
        return {
            "scan_mode": self.results.get("scan_mode"),
            "scan_start": self.results.get("scan_start"),
            "scan_end": self.results.get("scan_end"),
            "overall_risk": analysis.get("overall_risk", "unknown"),
            "threat_count": analysis.get("threat_count", {}),
            "modules_run": self.results.get("modules_run", []),
            "critical_findings": analysis.get("critical_findings", [])
        }
    
    def stop_scan(self):
        """Stop current scan / Dừng quét hiện tại"""
        self.is_scanning = False
        self.logger.info("Quét đã dừng bởi người dùng")
